<p align="center">
  <img src="assets/banner.svg" alt="Exposure" width="100%" />
</p>

[English](README.md) | **简体中文**

**基于 Rust 构建的零信任多跳反向代理、后量子加密服务网格、边缘 WAF/防护与遥测平台。**

Exposure 通过可组合的 **Ingress**、**Relay**、**Egress** 和 **Maintainer** 节点，在不可信网络中安全发布内网或 NAT 后的服务，并由内置 Web 管理面板的集中式 **Control** 控制面统一编排与下发配置。

---

## 系统架构

<p align="center">
  <img src="assets/architecture.svg" alt="Exposure 系统架构" width="100%" />
</p>

关于协议细节、安全模型与子系统设计的完整说明，请参阅 [DESIGN.zh-CN.md](DESIGN.zh-CN.md)。

---

## 核心特性

- **后量子多传输层加密网格（`exposure-link`）**
  - 节点间通信采用 **ML-KEM-768 + Noise（`Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`）** 混合后量子加密，支持 **TCP、TLS、HTTP/2、WebSocket、QUIC 与 Unix Socket** 多传输层承载，并基于 **Yamux** 进行流多路复用。
  - 通过带随机数、时间戳与 Noise 通道绑定的 `HelloFrame` 实现双向 **ML-DSA-65**（NIST FIPS 204，基于 `aws-lc-rs`）身份认证。
  - 支持 **按需连接（on-demand）**、持久化 **出站/入站隧道（tunnel）**（NAT 穿透）与 **引导接入（bootstrap）** 链路。
  - 支持按链路配置 **最大带宽上限**（`max_bandwidth_bps`）、四级 **QoS 优先级调度**（`low` / `normal` / `high` / `critical`）及拥塞自动分流：发生积压时标记 `DEGRADED` 并将新流量切换至健康备选路径。
- **可组合的节点角色（`exposure-node`）**
  - **Ingress**：终结 HTTP/1.1、HTTP/2、**HTTP/3（QUIC/UDP，`Alt-Svc`）** 与 **L4 TCP/SNI/PROXYv2** 流量；在建连阶段执行 AutoBan 拒连、运行 Entry Guard 与 WAF、提供无锁 **Edge HTTP Cache**，并在 Ingress 与 Egress 共置同一节点时走零拷贝本地快路径。
  - **Relay**：按多跳路径转发数据流，内置防环路机制（`TTL` 与跳数追踪）及基于健康度与拥塞负载的多路径选择。
  - **Egress**：基于 `origin_node_tag` 强制校验 `allow_from` 访问控制（默认拒绝），通过连接池向本地后端代理 HTTP/1.1、HTTP/2（`h2`/`h2c`）、WebSocket 与 L4 TCP，并支持主动健康检查。
  - **Maintainer**：负责 **ACME DNS-01** 证书签发与续期（Cloudflare、阿里云 DNS、Webhook、Exec Hook 或自签名模式），执行 Control 签名的 DNS A/AAAA 同步，并聚合节点遥测数据。
- **边缘 Entry Guard、OWASP CRS WAF 与 EvilPot 蜜罐**
  - 支持 CIDR 黑白名单、**GeoBlock** 地理封锁策略、命名 **令牌桶限流**（`429` + `Retry-After`）以及带本地 TTL 与负缓存的 **AbuseIPDB** IP 信誉检查。
  - 内置预编译 `RegexSet` **OWASP CRS WAF**（`off` / `monitor` / `block` / `evilpot`），支持 multipart 上传防伪造加固，并集成 **EvilPot** 蜜罐/焦油坑引擎用于攻击诱捕与行为分析。
  - 结合乱序免疫的 TLS `ClientHello` 指纹（`tls_ja3`）与被动 RFC 9001/9369 QUIC 指纹（`quic_fp`）进行服务端评分，内置 `/cdn-cgi/` **SHA-256 工作量证明（PoW）** 挑战页与 HMAC 签名通行 Cookie。
- **集中式控制面与 Web 管理面板（`exposure-control` + `web/`）**
  - 将声明式 `Topology` YAML 编译为各节点的 **ML-DSA-65** 签名配置包，并在编译期校验路由环路、缺失 ACL 及不可达节点。
  - 基于 SQLite（`rusqlite`）持久化状态，支持配置版本对比与一键回滚、审计日志、Active/Standby 角色控制，以及零前端框架依赖的内置 Web 管理面板（多主题与多语言）。
- **隐私友好的遥测系统**
  - 支持采样会话日志，默认对客户端 IP 进行 HMAC 哈希脱敏（`store_raw_ip: false`），原子磁盘分段写入，提供逐跳延迟拆解与分钟级服务摘要。

---

## 快速开始

### 1. 一键安装（Linux systemd，推荐）

自动拉取最新 GitHub Release（校验 `SHA256SUMS.txt`）、交互式配置 `node` 或 `control`、注册加固版 `systemd` 服务并输出 **Onboarding** 引导信息：

```bash
curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash
```

非交互模式示例：

```bash
# 安装并启动 Ingress + Relay 节点
curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash -s -- \
  --role node -y --tag ingress-hk --listen 0.0.0.0:10802 --ingress --relay

# 安装并启动 Control 控制面
curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash -s -- \
  --role control -y --panel 127.0.0.1:8090

# 卸载（附加 --purge 将同时清理 /etc/exposure 与 /var/lib/exposure）
sudo ./install.sh --uninstall
```

> 可通过 `--bin /path/to/exposure` 安装本地编译产物，或通过 `--version <tag>` 指定版本。

### 2. 从源码构建

前置依赖：Rust 工具链（2024 edition）、Node.js 与 `pnpm`（设置 `EXPOSURE_USE_PREBUILT_WEB=1` 可复用已有的 `web/dist`）。

```bash
cargo build --release --bin exposure
```

编译产物位于 `target/release/exposure`。

### 3. 初始化控制面与首个节点

```bash
# 1. 生成节点配置（首次启动输出有效期 10 分钟的一次性 5 词引导口令）
./target/release/exposure init-node \
  --tag edge-1 \
  --output ./node.yaml \
  --listen 0.0.0.0:10802 \
  --ingress --egress

# 2. 初始化 Control 控制面配置
./target/release/exposure init-control \
  --id control-1 \
  --output ./control.yaml \
  --panel 127.0.0.1:8090 \
  --admin-user admin \
  --admin-password "change-me-now" \
  --bootstrap-tag edge-1 \
  --bootstrap-addr 127.0.0.1:10802 \
  --bootstrap-passphrase "<five-word-passphrase>"

# 3. 在不同终端分别启动 Node 与 Control
./target/release/exposure node --config ./node.yaml
./target/release/exposure control --config ./control.yaml
```

浏览器打开 `http://127.0.0.1:8090` 即可访问 Control Web 管理面板。

如果 Control 面板位于反向代理之后，请在 Control YAML 中配置 `panel_public_origin: https://control.example.com`；若需要使用代理提供的真实客户端地址，另设置 `trusted_proxy_ips: [127.0.0.1]`（替换为实际直连代理 IP），并确保代理覆盖而非追加 X-Forwarded-* 头。未受信的转发头将被忽略。浏览器 Cookie 变更请求须同源；CLI 可继续使用 Bearer token。

### 4. 校验拓扑文件

```bash
./target/release/exposure validate-topology --file examples/topology.yaml
```

---

## 性能基准

测试环境：**2 vCPU（`Intel Xeon Platinum 8481C`）、7.8 GiB RAM、Linux 6.12**（`rustc 1.100.1`、`nginx 1.22.1`，HTTP/1.1 Keep-Alive，1 KiB 响应体，全部 0 错误）。Exposure 全功能模式开启 Entry Guard、OWASP CRS WAF、EdgeCache 与遥测（不调用外部 AbuseIPDB API）。

| 测试场景 | nginx 1.22.1 | Exposure 纯单机 | Exposure 全功能 | 说明 |
| :--- | ---: | ---: | ---: | :--- |
| **OneReq (`c=1`)** | 20,018 RPS (`0.048 ms`) | 11,201 RPS (`0.087 ms`) | 8,994 RPS (`0.106 ms`) | 单请求 `p50` |
| **高并发 GET (`c=64`)** | 64,390 RPS (`0.966 ms`) | 22,714 RPS (`2.813 ms`) | 18,713 RPS (`3.398 ms`) | 0ms 本地回环后端 |
| **POST 1 KiB + WAF (`c=64`)** | 62,871 RPS (无 WAF) | 22,008 RPS (无 WAF) | 17,262 RPS (`3.694 ms`) | WAF Body 扫描 `p50 = 7 µs` |
| **20ms 阻塞上游 (`c=128`)** | 5,892 RPS (`21.55 ms`) | 5,767 RPS (`22.02 ms`) | 5,750 RPS (`22.12 ms`) | 达 nginx 的 **97.6%–97.9%** |
| **EdgeCache 命中 (`c=64`)** | — | — | **33,740 RPS** (`1.891 ms`) | 服务端 `p50 = 10 µs` |
| **16 MiB 流式传输 (`c=8`)** | 988 MB/s | 1,614 MB/s | **1,624 MB/s** | 峰值 RSS 仅 `35.9 MB` |
| **跨进程加密网格 (`c=64`)** | — | 14,397 RPS (0 跳) | 12,249 RPS (1 跳) / 11,182 RPS (2 跳) | ML-KEM-768 + Noise + Yamux |

复现步骤与交互式 HTML 看板生成方法见 [`bench/README.md`](bench/README.md)。

---

## Workspace 结构

| Crate / 目录 | 职责 |
| :--- | :--- |
| [`crates/exposure-core`](crates/exposure-core) | 共享配置结构、ML-DSA-65/HMAC/PoW 密码学原语、线协议帧、路由辅助、分段存储、遥测类型及内嵌前端资源。 |
| [`crates/exposure-link`](crates/exposure-link) | 混合后量子 ML-KEM-768 + Noise XXpsk0 传输加密、多传输层（`tcp`/`tls`/`h2`/`ws`/`quic`/`unix`）、Yamux 多路复用、`HelloFrame` 握手、QoS 调度与链路探测。 |
| [`crates/exposure-node`](crates/exposure-node) | 节点运行时：Ingress（HTTP/1.1、H2、H3/QUIC、L4 TCP/SNI）、Relay、Egress、Maintainer（ACME DNS-01 与遥测）、OWASP CRS WAF、EvilPot、EdgeCache、Entry Guard 与日志。 |
| [`crates/exposure-control`](crates/exposure-control) | 控制面运行时、Topology YAML 编译器、SQLite 持久化、签名配置包分发及 Axum HTTP API / Web UI 服务。 |
| [`crates/exposure-cli`](crates/exposure-cli) | `exposure` CLI（`init-node`、`init-control`、`node`、`control`、`keygen`、`validate-topology`）及端到端网格集成测试。 |
| [`web`](web) | 原生 HTML/CSS/JS 实现的 Control 管理面板（`web/control`）与 `/cdn-cgi/` PoW 挑战页（`web/challenge`）。参见 [`web/I18N.md`](web/I18N.md)。 |
| [`bench`](bench) | 独立 Rust 压测驱动器（`bench/driver`）、基准脚本与交互式 HTML 看板生成器。 |
| [`examples`](examples) | 多节点拓扑配置示例 [`topology.yaml`](examples/topology.yaml)。 |

---

## 开发与分支流程

日常提交全部进入 **`dev`** 集成分支；**`main`** 为可发布分支，仅通过 GitHub 上评审通过的 `dev` → `main` PR 更新，版本从 `main` 打标签发布。

```bash
git checkout dev
git pull --ff-only main dev
# ... 提交 ...
git push main dev
# 在 GitHub 发起 PR：base main <- compare dev
```

每个克隆执行一次 `git config core.hooksPath .githooks` 启用内置 pre-commit 钩子，阻止误提交到 `main`。完整流程见 [CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md)。

---

## 测试与许可证

```bash
cargo test --workspace
```

基于 **MIT** 协议开源。
