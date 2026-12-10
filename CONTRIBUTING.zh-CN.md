# 参与贡献 Exposure

[English](CONTRIBUTING.md) | **简体中文**

## 分支模型

Exposure 采用双分支模型：

| 分支 | 用途 | 推送方 |
| :--- | :--- | :--- |
| `dev` | 默认集成分支，日常开发提交全部进入此分支。 | 维护者与贡献者 |
| `main` | 稳定、可发布分支，仅通过 `dev` → `main` 的 PR 评审合并更新。 | 合并 PR 时更新 |

```
功能开发 ──► dev ──► Pull Request ──► main ──► 打标签 ──► GitHub Release
```

GitHub 默认分支保持 **`main`**：它是稳定的对外分支，安装脚本与 Release 都以它为准；`dev` 是集成分支。功能 PR 的 base 选 `dev`，只有发布 PR 的 base 选 `main`。

- **默认提交到 `dev`。** 开始工作前先执行 `git checkout dev && git pull`。
- **不要直接向 `main` 提交。** 仓库内置了 pre-commit 钩子，会拒绝在 `main` 上的提交；每个克隆只需启用一次：

  ```bash
  git config core.hooksPath .githooks
  ```

  如确需直接提交，可用 `ALLOW_MAIN_COMMIT=1 git commit ...` 临时绕过。
- **通过 GitHub 上的 PR 晋级代码：** 发起 `dev` → `main` 的 PR，等待检查与评审通过后合并，不要在本地直接 push `main`。
- **不要直接向 `main` 发起 PR。** 唯一允许指向 `main` 的 PR 是 collaborator 从 `dev` 发起的发布 PR；其他指向 `main` 的 PR 会被 bot（`.github/workflows/pr-policy.yml`）自动评论并关闭。
- **版本从 `main` 发布。** 合并后在该提交上打标签（`vX.Y.Z`）并发布 GitHub Release，`.github/workflows/release.yml` 会自动构建二进制。

## 本地工作流

```bash
# 从集成分支开始
git checkout dev
git pull --ff-only main dev

# 改动较大时从 dev 拉出主题分支
git checkout -b feat/my-change
# ... 提交 ...
git checkout dev
git merge --ff-only feat/my-change
git push main dev

# 功能 PR：base: dev  <-  compare: feat/my-change
# 发布 PR：base: main <-  compare: dev
```

小修复可以直接提交到 `dev`。请沿用现有提交风格，使用 Conventional Commits（`feat:`、`fix:`、`docs:`、`chore:`、`refactor:`、`test:`）保持历史清晰。

## 发起 PR 前

```bash
cargo fmt --all -- --check
cargo test --workspace
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
pnpm --dir web i18n:check
```

PR 描述中请写清变更摘要、动机，以及对部署或配置的影响。`.github/pull_request_template.md` 模板已包含必要条目。

## 合并策略

- 功能 PR 目标为 `dev`；发布 PR 目标为 `main`，来源为 `dev`。
- 主题分支建议使用 **Squash merge**，`dev` → `main` 建议使用 **Merge commit**，以便追溯发布历史。
- 合并后 `main` 即为发布基准，`dev` 继续接收新开发内容。

## 仓库设置（维护者）

GitHub 默认分支保持 `main`，让新克隆和安装说明落在稳定代码上。在 **Settings → Branches** 中保护 `main`（要求 PR、要求检查通过、禁止直接 push）；`dev` 可选只要求检查通过。无需修改默认分支。
