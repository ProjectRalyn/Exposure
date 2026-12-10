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

GitHub's default branch stays **`main`**: it is the stable, user-facing branch used by the install script and releases. `dev` is where work integrates. When opening a feature PR, set the base to `dev`; only the release PR uses `main` as the base.

- **Commit to `dev` by default.** `git checkout dev && git pull` before starting work.
- **Never commit directly to `main`.** The repository ships a pre-commit hook that rejects commits on `main`; enable it once per clone with:

  ```bash
  git config core.hooksPath .githooks
  ```

  For the rare intentional direct commit, override with `ALLOW_MAIN_COMMIT=1 git commit ...`.
- **Promote changes with a pull request on GitHub:** open `dev` → `main`, let checks and review pass, then merge. Do not fast-forward or push `main` locally.
- **Do not open a pull request directly to `main`.** The only PR allowed to target `main` is `dev` → `main`, opened by a repository collaborator. A bot (`.github/workflows/pr-policy.yml`) automatically comments on and closes any other PR that targets `main`.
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

# Feature PR in the GitHub UI:   base: dev  <-  compare: feat/my-change
# Release PR in the GitHub UI:   base: main <-  compare: dev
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

- Feature PRs target `dev`; release PRs target `main` and come from `dev`.
- Prefer **squash merge** for topic branches and **merge commit** for `dev` → `main` so the release history stays traceable.
- After merging, `main` is the source of truth for releases; `dev` continues to receive new work.

## Repository settings (maintainers)

Keep the GitHub default branch as `main` so clones and install instructions land on stable code. Protect `main` under **Settings → Branches** (require a pull request, require checks, block direct pushes); optionally protect `dev` with required checks only. No default-branch change is required.
