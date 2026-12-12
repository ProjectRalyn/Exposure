// Random configuration secrets must never fall back to a non-cryptographic generator.
export function randomSecretHex(bytes = 32, cryptoProvider = globalThis.crypto) {
  if (!cryptoProvider?.getRandomValues) throw new Error("Secure random generation unavailable");
  const buf = new Uint8Array(bytes);
  cryptoProvider.getRandomValues(buf);
  return Array.from(buf, b => b.toString(16).padStart(2, "0")).join("");
}
