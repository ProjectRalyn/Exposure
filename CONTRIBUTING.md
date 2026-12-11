# Contributing to Exposure

**English** | [简体中文](CONTRIBUTING.zh-CN.md)

Thank you for your interest in contributing to Exposure! Whether you are reporting a bug, improving documentation, translating the UI, or submitting a pull request, your help is welcome.

---

## Ways to Contribute

- **Report bugs** — Open an issue with clear reproduction steps so maintainers can diagnose it quickly.
- **Suggest enhancements** — Propose new features, protocol improvements, or ergonomics tweaks in an issue before writing large patches.
- **Improve docs & i18n** — Fix typos, clarify setup guides, or update Web UI translations (see [web/I18N.md](web/I18N.md)).
- **Submit code** — Pick up an open issue or fix a bug and open a pull request against `dev`.

---

## Reporting Issues

Before opening a new issue, please search existing issues to see if it has already been reported.

When filing a bug report, include:
- Exposure version or commit hash (`exposure --version` or `git rev-parse --short HEAD`)
- OS and architecture (e.g. `Linux x86_64`, `macOS arm64`)
- Relevant config or topology snippets (**redact all keys, tokens, and passwords**)
- Steps to reproduce and the observed vs. expected behavior
- Relevant logs

> **Security issues:** Please do **not** open a public issue for security vulnerabilities. Report them privately via GitHub Security Advisories or email the maintainers directly.

---

## Development Setup

### Prerequisites

- **Rust toolchain** (2024 edition, `rustfmt` and `clippy` components)
- **Node.js** (v22+) and **pnpm** (v10+) for the Web UI

### Building Locally

```bash
# 1. Build the Web Admin Panel & challenge assets
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Build the Rust workspace
cargo build --workspace
```

If you are only working on Rust code and do not need to rebuild the frontend, you can reuse an existing `web/dist` directory:

```bash
EXPOSURE_USE_PREBUILT_WEB=1 cargo build --workspace
```

### Project Layout

- `crates/exposure-core` — Config schemas, cryptography, wire protocol, storage, and embedded web assets
- `crates/exposure-link` — Post-quantum encrypted multi-transport mesh and QoS scheduling
- `crates/exposure-node` — Node runtime (Ingress, Relay, Egress, Maintainer, WAF, EdgeCache, EvilPot)
- `crates/exposure-control` — Control plane, topology compiler, SQLite persistence, and Web UI API
- `crates/exposure-cli` — `exposure` CLI binary and end-to-end mesh tests
- `web/` — Vanilla HTML/CSS/JS frontend for the Control Admin Panel and PoW Challenge pages

For architecture and protocol details, see [DESIGN.md](DESIGN.md).

---

## Branching & Pull Request Workflow

Exposure uses two long-lived branches:

- **`dev`** — Active integration branch. **All feature and bug-fix PRs must target `dev`.**
- **`main`** — Stable release branch, updated only via `dev` → `main` release PRs from maintainers.

> [!NOTE]
> Direct PRs to `main` (other than `dev` → `main` release PRs) are automatically closed by CI.

> [!TIP]
> **Maintainers:** after merging a `dev` → `main` release PR, `main` is back-merged into `dev` automatically by [`.github/workflows/backmerge.yml`](.github/workflows/backmerge.yml). The merge commit lives only on `main`, so without this step GitHub reports `dev` as “N commits behind” even though the file contents are identical. If the workflow is disabled or stops on a conflict, do it manually:
>
> ```bash
> git checkout dev
> git pull --ff-only
> git merge <remote>/main
> git push
> ```

### Submitting a Pull Request

1. **Fork** the repository on GitHub and clone your fork locally:

   ```bash
   git clone https://github.com/<your-username>/Exposure.git
   cd Exposure
   git remote add upstream https://github.com/ProjectRalyn/Exposure.git
   ```

2. **Create a branch** off `upstream/dev`:

   ```bash
   git fetch upstream
   git checkout -b feat/short-description upstream/dev
   ```

3. **Make your changes** and commit them using [Conventional Commits](https://www.conventionalcommits.org/) (e.g. `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`):

   ```bash
   git commit -m "fix(node): handle idle stream timeout cleanly"
   ```

   *(Optional)* If you have push access to the upstream repo, enable the local pre-commit hook once per clone to guard against accidental commits on `main`:

   ```bash
   git config core.hooksPath .githooks
   ```

4. **Push** your branch to your fork and open a pull request targeting **`dev`** on `ProjectRalyn/Exposure`. Fill out the PR template (`.github/pull_request_template.md`) with a clear summary of what changed, why, and any config or deployment impact.

---

## Checks & Testing

Please run the relevant checks locally before opening or updating a PR:

### Rust

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace --lib --bins
```

To run the end-to-end mesh integration tests:

```bash
cargo test -p exposure-cli --test e2e_mesh -- --test-threads=1
```

### Web UI

```bash
pnpm --dir web build
pnpm --dir web i18n:check
node --test web/scripts/log-grouping.test.mjs
```

If you add or modify user-facing strings in `web/`, run `pnpm --dir web i18n:extract` and update the locale files as described in [web/I18N.md](web/I18N.md).

---

## Review Guidelines

- Keep PRs focused on a single concern so they are easy to review.
- Add tests for new features or bug fixes where practical.
- Avoid unrelated formatting or refactoring churn in the same PR.

---

## License

By contributing to Exposure, you agree that your contributions will be licensed under the [MIT License](LICENSE).
