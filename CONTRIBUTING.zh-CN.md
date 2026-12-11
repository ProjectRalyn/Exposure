# 参与贡献 Exposure

[English](CONTRIBUTING.md) | **简体中文**

感谢你对 Exposure 的关注！无论是反馈 Bug、完善文档、补充界面翻译，还是提交代码，我们都非常欢迎你的参与。

---

## 贡献方式

- **反馈 Bug** — 提交 Issue 并附上清晰的复现步骤，帮助维护者快速定位问题。
- **提出功能建议** — 在编写大规模改动前，先通过 Issue 讨论新特性、协议调整或体验优化方案。
- **完善文档与国际化** — 修正错别字、补充部署说明，或更新 Web 界面翻译（参见 [web/I18N.md](web/I18N.md)）。
- **提交代码** — 认领尚未解决的 Issue 或修复问题，并向 `dev` 分支发起 Pull Request。

---

## 提交 Issue

在创建新 Issue 之前，请先搜索已有 Issue，确认问题是否已被反馈。

提交 Bug 报告时，建议包含以下信息：
- Exposure 版本或提交哈希（`exposure --version` 或 `git rev-parse --short HEAD`）
- 操作系统与架构（例如 `Linux x86_64`、`macOS arm64`）
- 相关的配置或拓扑片段（**请务必脱敏，移除所有密钥、Token 和密码**）
- 复现步骤，以及实际表现与预期表现的差异
- 相关日志输出

> **安全漏洞说明：** 如发现安全漏洞，请**不要**公开提交 Issue，请通过 GitHub Security Advisories 或邮件私下联系维护者。

---

## 本地开发环境

### 环境要求

- **Rust 工具链**（2024 edition，需包含 `rustfmt` 与 `clippy` 组件）
- **Node.js**（v22+）与 **pnpm**（v10+），用于构建 Web 管理界面

### 本地构建

```bash
# 1. 构建 Web 管理面板与 PoW 验证页资源
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 构建 Rust 工作区
cargo build --workspace
```

如果你只修改 Rust 代码且无需重新构建前端，可以复用已有的 `web/dist` 目录：

```bash
EXPOSURE_USE_PREBUILT_WEB=1 cargo build --workspace
```

### 目录结构

- `crates/exposure-core` — 配置结构、密码学原语、线协议、分段存储与内嵌前端资源
- `crates/exposure-link` — 后量子加密多传输层网格与 QoS 调度
- `crates/exposure-node` — 节点运行时（Ingress、Relay、Egress、Maintainer、WAF、EdgeCache、EvilPot）
- `crates/exposure-control` — 控制面、拓扑编译器、SQLite 持久化与 Web UI API
- `crates/exposure-cli` — `exposure` 命令行入口与端到端网格集成测试
- `web/` — 基于原生 HTML/CSS/JS 的控制面板与 PoW 验证页前端

关于架构与协议细节，请参阅 [DESIGN.zh-CN.md](DESIGN.zh-CN.md)。

---

## 分支规范与提交流程

Exposure 维护两个长期分支：

- **`dev`** — 日常集成分支。**所有功能开发与问题修复的 PR 都必须以 `dev` 为目标分支。**
- **`main`** — 稳定发布分支，仅通过维护者发起的 `dev` → `main` 发布 PR 进行更新。

> [!NOTE]
> 直接向 `main` 发起的其他 PR 会被 CI 自动关闭。

> [!TIP]
> **维护者：** 每次合并 `dev` → `main` 发布 PR 后，[`.github/workflows/backmerge.yml`](.github/workflows/backmerge.yml) 会自动把 `main` 回合（back-merge）到 `dev`。合并提交只存在于 `main` 上，不做这一步 GitHub 会显示 `dev`“落后 `main` N 个提交”，即使两边文件内容完全一致。如果 workflow 被禁用或因冲突停止，请手动执行：
>
> ```bash
> git checkout dev
> git pull --ff-only
> git merge <remote>/main
> git push
> ```

### 发起 Pull Request

1. 在 GitHub 上 **Fork** 本仓库，并将你的 Fork 克隆到本地：

   ```bash
   git clone https://github.com/<your-username>/Exposure.git
   cd Exposure
   git remote add upstream https://github.com/ProjectRalyn/Exposure.git
   ```

2. 基于 `upstream/dev` 创建功能分支：

   ```bash
   git fetch upstream
   git checkout -b feat/short-description upstream/dev
   ```

3. 完成修改后，按照 [Conventional Commits](https://www.conventionalcommits.org/) 规范提交代码（如 `feat:`、`fix:`、`docs:`、`refactor:`、`test:`、`chore:`）：

   ```bash
   git commit -m "fix(node): handle idle stream timeout cleanly"
   ```

   *（可选）* 如果你有上游仓库的直接推送权限，可在本地启用仓库自带的 pre-commit 钩子，防止误向 `main` 提交：

   ```bash
   git config core.hooksPath .githooks
   ```

4. 将分支 **Push** 到你的 Fork，并在 `ProjectRalyn/Exposure` 上发起目标分支为 **`dev`** 的 Pull Request。请按照 PR 模板（`.github/pull_request_template.md`）简要说明变更内容、原因以及对配置或部署的影响。

---

## 检查与测试

在发起或更新 PR 前，请在本地运行相关检查：

### Rust

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace --lib --bins
```

如需运行端到端网格集成测试：

```bash
cargo test -p exposure-cli --test e2e_mesh -- --test-threads=1
```

### Web 前端

```bash
pnpm --dir web build
pnpm --dir web i18n:check
node --test web/scripts/log-grouping.test.mjs
```

如果在 `web/` 中新增或修改了界面文案，请运行 `pnpm --dir web i18n:extract` 并按 [web/I18N.md](web/I18N.md) 更新语言文件。

---

## 评审建议

- 尽量让每个 PR 聚焦于单一问题或功能，方便快速评审。
- 为新功能或 Bug 修复补充相应的单元测试或集成测试。
- 避免在同一个 PR 中混入无关的格式化或大范围重构。

---

## 开源协议

向 Exposure 提交贡献即表示你同意你的代码将基于 [MIT License](LICENSE) 发布。
