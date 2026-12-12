import test from "node:test";
import assert from "node:assert/strict";
import { createControlStore, normalizeSpec } from "../control/store.js";
import { createLatestRequestGate } from "../control/request-generation.js";
import { randomSecretHex } from "../control/secure-random.js";

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
test("pending save never overwrites newer edits or undo history", async () => {
  const pending = deferred();
  let submitted;
  const store = createControlStore({ api: (_path, opts) => { submitted = JSON.parse(opts.body); return pending.promise; } });
  store.setFromServer({ draft_revision: "old", spec: { nodes: { edge: { roles: { ingress: true } } } } }, true);
  store.mutate(s => s.nodes.edge.ingress.server_header = "first");
  const save = store.deploy({ push: false });
  assert.equal(submitted.expected_revision, "old");
  assert.equal(store.saving, true);
  await assert.rejects(store.deploy(), /already in progress/);
  store.mutate(s => s.nodes.edge.ingress.server_header = "second");
  pending.resolve({ spec: submitted.spec, draft_revision: "new", publication_state: "saved" });
  await save;
  assert.equal(store.spec.nodes.edge.ingress.server_header, "second");
  assert.equal(store.savedSpec.nodes.edge.ingress.server_header, "first");
  assert.equal(store.dirty, true);
  assert.equal(store.draftRevision, "new");
  assert.ok(store.undoStack.length);
  assert.equal(store.saving, false);
  assert.equal(store.publicationState, "saved");
});

test("canonical redaction and post-submit edits rebase without losing either", async () => {
  const pending = deferred();
  const store = createControlStore({ api: () => pending.promise });
  store.setFromServer({spec:{nodes:{edge:{roles:{ingress:true}, ingress:{clearance_secret:"********"}}}}}, true);
  store.mutate(s => s.nodes.edge.ingress.clearance_secret = "new-secret-example");
  const save = store.deploy({push: true});
  store.mutate(s => s.nodes.edge.ingress.server_header = "new-edit");
  pending.resolve({spec:{nodes:{edge:{roles:{ingress:true}, ingress:{clearance_secret:"********"}}}},push_errors:["offline"],publication_state:"partial"});
  await save;
  assert.equal(store.spec.nodes.edge.ingress.clearance_secret, "********");
  assert.equal(store.spec.nodes.edge.ingress.server_header, "new-edit");
  assert.equal(store.publicationState, "partial");
  assert.equal(store.dirty,true);
});

test("node-level PROXY v2 survives normalization, including explicit false", () => {
  for (const v of [true,false,null]) {
    const s = normalizeSpec({ nodes: { edge: { roles: { egress: true }, egress: { services: { tcp: { backend: "127.0.0.1:9000", protocol: "raw-tcp", proxy_protocol_v2: v } } } } } });
    assert.equal(s.nodes.edge.egress.services.tcp.proxy_protocol_v2,v);
  }
});

test("old response and old error cannot replace latest filter results", async () => {
  const latest = createLatestRequestGate();
  const slow = deferred(), fast = deferred(), staleError = deferred();
  const a = latest("logs", () => slow.promise);
  const b = latest("logs", () => staleError.promise);
  const c = latest("logs", () => fast.promise);
  fast.resolve("new");
  assert.deepEqual(await c, {current:true,value:"new"});
  slow.resolve("old"); staleError.reject(new Error("old error"));
  assert.deepEqual(await a,{current:false});
  assert.deepEqual(await b,{current:false});
  assert.deepEqual(await latest("analytics",async()=>"independent"),{current:true,value:"independent"});
});

test("failed save retains draft and releases in-flight state", async () => {
  const store=createControlStore({api: async()=>{throw new Error("conflict")}});
  store.setFromServer({spec:{nodes:{edge:{roles:{ingress:true}}}}},true);
  store.mutate(s=>s.nodes.edge.ingress.server_header="new");
  await assert.rejects(store.deploy(),/conflict/);
  assert.equal(store.saving,false);
  assert.equal(store.dirty,true);
  assert.equal(store.spec.nodes.edge.ingress.server_header,"new");
});

test("secret generation fails closed without WebCrypto", () => {
  assert.throws(() => randomSecretHex(32, null), /Secure random generation unavailable/);
  const secret=randomSecretHex(32);
  assert.match(secret,/^[0-9a-f]{64}$/);
});
