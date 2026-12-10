# Contributing to Exposure

**English** | [简体中文](CONTRIBUTING.zh-CN.md)

## Branch model

Exposure uses a two-branch model:

| Branch | Purpose | Who pushes |
| :--- | :--- | :--- |
| `dev` | Default integration branch. All day-to-day commits land here. | Maintainers and contributors |
| `main` | Stable, release-ready branch. Only updated through reviewed pull requests from `dev`. | Merge of `dev` → `main` PRs |

```
feature work ──► dev ──► pull request ──► main ──► tag ──► GitHub Release
```

- **Commit to `dev` by default.** `git checkout dev && git pull` before starting work.
- **Never commit directly to `main`.** The repository ships a pre-commit hook that rejects commits on `main`; enable it once per clone with:

  ```bash
  git config core.hooksPath .githooks
  ```

  For the rare intentional direct commit, override with `ALLOW_MAIN_COMMIT=1 git commit ...`.
- **Promote changes with a pull request on GitHub:** open `dev` → `main`, let checks and review pass, then merge. Do not fast-forward or push `main` locally.
- **Releases are cut from `main`.** After a merge, tag the commit (`vX.Y.Z`) and publish a GitHub Release; `.github/workflows/release.yml` builds the binaries.

## Local workflow

```bash
# Start from the integration branch
git checkout dev
git pull --ff-only main dev

# Create a topic branch off dev when the change is large
git checkout -b feat/my-change
# ... commit ...
git checkout dev
git merge --ff-only feat/my-change
git push main dev

# Then open the PR in the GitHub UI:
#   base: main   <-   compare: dev
```

Small fixes can be committed directly on `dev`. Keep the history readable with Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`), matching the existing log.

## Before opening a PR

```bash
cargo fmt --all -- --check
cargo test --workspace
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
pnpm --dir web i18n:check
```

Include a short summary, the motivation, and any deployment or config impact in the PR description. The template in `.github/pull_request_template.md` covers the essentials.

## Merging policy

- PRs target `main` and come from `dev` (or a topic branch already merged into `dev`).
- Prefer **squash merge** for topic branches and **merge commit** for `dev` → `main` so the release history stays traceable.
- After merging, `main` is the source of truth for releases; `dev` continues to receive new work.

## Repository settings (maintainers)

The GitHub default branch is expected to be `dev` so new clones, PRs, and the "base" selector point at the integration branch. Configure it under **Settings → Branches → Default branch**, and protect `main` (require a pull request and passing checks). CLI equivalent:

```bash
gh api -X PATCH repos/ProjectRalyn/Exposure \
  -f default_branch=dev
```
