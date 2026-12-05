<p align="center">
  <img src="assets/banner.svg" alt="Exposure" width="100%" />
</p>

[English](README.md) | **简体中文**

**基于 Rust 构建的零信任多跳反向代理、后量子加密服务网格、边缘 WAF/防护与遥测平台。**

Exposure 支持通过可组合的 **Ingress**、**Relay**、**Egress** 和 **Maintainer** 节点，在不可信网络中安全地暴露内网或 NAT 后的服务，并由内置 Web 管理面板的集中式 **Control** 控制面统一编排与下发配置。

---

## 快速开始

### 1. 一键安装（Linux systemd，推荐）

运行安装脚本会自动从最新 GitHub Release 拉取对应架构产物（并通过 `SHA256SUMS.txt` 校验完整性）、交互式引导填写 `node` 或 `control` 的初始化参数、注册加固版 `systemd` 服务，并在完成后直接输出可直接填入 Control 面板 **Onboarding** 页面的信息（含一次性 5 词口令、节点公钥与接入地址）：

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

> 如需使用本地编译的二进制文件，可传入 `--bin /path/to/exposure`；如需指定版本，可传入 `--version <tag>`。

### 2. 从源码构建（手动部署）

前置依赖：
- Rust 工具链（`rustc` / `cargo`，2024 edition）
- Node.js 与 `pnpm` —— release 构建会自动内嵌前端资源并执行 `pnpm --dir web build`
  （如需复用已有的 `web/dist`，可设置 `EXPOSURE_USE_PREBUILT_WEB=1`）

```bash
# 可选：手动构建前端（例如检查 web/dist）
cd web && pnpm install --frozen-lockfile && pnpm build && cd ..

# 构建 Release 二进制文件
cargo build --release --bin exposure
```

编译产物位于 `target/release/exposure`。

### 3. 初始化控制面与首个节点

生成节点配置（首次启动节点时将输出一个有效期为 10 分钟的一次性 5 词引导口令）：

```bash
./target/release/exposure init-node \
  --tag edge-1 \
  --output ./node.yaml \
  --listen 0.0.0.0:10802 \
  --ingress --egress
```

初始化 Control 控制面配置：

```bash
./target/release/exposure init-control \
  --id control-1 \
  --output ./control.yaml \
  --panel 127.0.0.1:8090 \
  --admin-user admin \
  --admin-password "change-me-now" \
  --bootstrap-tag edge-1 \
  --bootstrap-addr 127.0.0.1:10802 \
  --bootstrap-passphrase "<five-word-passphrase>"
```

在不同终端中分别启动 Node 与 Control：

```bash
./target/release/exposure node --config ./node.yaml
./target/release/exposure control --config ./control.yaml
```

在浏览器中打开 `http://127.0.0.1:8090` 即可访问 Control Web 管理面板。

### 4. 校验拓扑文件

在应用声明式拓扑配置（参考 [`examples/topology.yaml`](examples/topology.yaml)）前，可使用 Control 编译器进行校验：

```bash
./target/release/exposure validate-topology --file examples/topology.yaml
```

---

## 核心特性

- **后量子加密多路复用网格链路（`exposure-link`）**
  - 节点间通信采用 **ML-KEM-768 + Noise（`Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`）** 混合后量子端到端加密，基于 **Yamux** 多路复用与 4 路分片 HTTP/2 连接池承载并发流量。
  - 通过带随机数、时间戳与 Noise 通道绑定的 `HelloFrame` 实现双向 **ML-DSA-65**（NIST FIPS 204，基于 `aws-lc-rs`）身份认证。
  - 支持 **按需连接（on-demand）**、持久化 **出站/入站隧道（tunnel）**（用于 NAT 穿透）以及 **引导接入（bootstrap）** 链路。
  - 支持按链路/隧道配置 **最大带宽上限**（`max_bandwidth_bps`）、按服务划分 **QoS 优先级调度**（`low` / `normal` / `high` / `critical`）及实时拥塞监控：发生积压时自动标记 `DEGRADED` 并将新请求分流至健康备选路径。
- **可组合的节点角色（`exposure-node`）**
  - **Ingress**：终结 HTTP/1.1、HTTP/2 及可选 **HTTP/3（QUIC over UDP）** 流量（自动下发 `Alt-Svc`、支持 SNI、动态 TLS 证书与握手阶段 AutoBan 拒连），执行 Entry Guard 与 WAF 策略、内置无锁 **Edge HTTP Cache**，并在 Ingress 与 Egress 共置同一节点时走本地直通快路径。
  - **Relay**：按多跳路径转发数据流，内置防环路机制（`TTL` 与跳数追踪）及基于健康度与拥塞负载的多路径节点选择。
  - **Egress**：基于 `origin_node_tag` 强制校验 `allow_from` 访问控制（默认拒绝），通过连接池向本地后端代理 HTTP/1.1、HTTP/2（`h2`/`h2c`）和 WebSocket，并支持本地后端健康检查。
  - **Maintainer**：负责 **ACME DNS-01** 证书签发与续期（支持 Cloudflare、阿里云 DNS、Webhook、Exec Hook 或自签名模式），聚合节点遥测数据并分发签名配置/证书包。
- **边缘 Entry Guard、OWASP CRS WAF 与信誉缓存**
  - 支持 CIDR 黑白名单过滤、命名 **令牌桶限流**（`429 Too Many Requests` + `Retry-After`）以及带本地 TTL 与负缓存的 **AbuseIPDB** IP 信誉检查。
  - 内置 **OWASP CRS WAF**，对请求头、查询参数与请求体规则全部构建预编译 `RegexSet` 索引，支持偏执等级异常评分，并对 `multipart/form-data` 上传进行防多态/伪造 MIME 绕过加固。
  - 结合扩展乱序免疫的 TLS `ClientHello` 指纹（`tls_ja3`）、被动解析的 RFC 9001/9369 QUIC 传输参数指纹（`quic_fp`）与 HTTP 请求头特征进行服务端评分（`off` / `silent` / `challenge` 模式），内置 `/cdn-cgi/` **SHA-256 工作量证明（PoW）** 挑战页与 HMAC 签名通行 Cookie。
- **集中式控制面与 Web 管理面板（`exposure-control` + `web/`）**
  - 将声明式 `Topology` YAML 编译为各节点的 **ML-DSA-65** 签名配置包，并在编译期校验路由环路、缺失 ACL 及不可达节点。
  - 基于 SQLite（`rusqlite`）持久化状态，支持配置版本对比与一键回滚、审计日志、Active/Standby 角色控制，以及零前端框架依赖的内置 Web 管理面板（支持明暗主题与多语言）。
- **隐私友好的遥测系统**
  - 支持采样会话日志，默认对客户端 IP 进行 HMAC 哈希脱敏（`store_raw_ip: false`），通过原子磁盘分段写入，并定期汇总分钟级服务摘要（HyperLogLog 去重估算 + 延迟直方图）。

---

## 性能基准

测试环境：**2 vCPU（`Intel Xeon Platinum 8481C`）、7.8 GiB RAM、Linux 6.12**（`rustc 1.100.1`、`nginx 1.22.1`，HTTP/1.1 Keep-Alive，1 KiB 响应体，全部 0 错误）。其中 Exposure 全功能模式开启 Entry Guard、OWASP CRS WAF、EdgeCache 与遥测（不调用外部 AbuseIPDB API）。

| 测试场景 | nginx 1.22.1 | Exposure 纯单机 | Exposure 全功能 | 说明 |
| :--- | ---: | ---: | ---: | :--- |
| **OneReq (`c=1`)** | 20,018 RPS (`0.048 ms`) | 11,201 RPS (`0.087 ms`) | 8,994 RPS (`0.106 ms`) | 单请求 `p50` |
| **高并发 GET (`c=64`)** | 64,390 RPS (`0.966 ms`) | 22,714 RPS (`2.813 ms`) | 18,713 RPS (`3.398 ms`) | 0ms 本地回环后端 |
| **POST 1 KiB + WAF (`c=64`)** | 62,871 RPS (无 WAF) | 22,008 RPS (无 WAF) | 17,262 RPS (`3.694 ms`) | WAF Body 扫描 `p50 = 7 µs` |
| **20ms 阻塞上游 (`c=128`)** | 5,892 RPS (`21.55 ms`) | 5,767 RPS (`22.02 ms`) | 5,750 RPS (`22.12 ms`) | 达 nginx 的 **97.6%–97.9%** |
| **EdgeCache 命中 (`c=64`)** | — | — | **33,740 RPS** (`1.891 ms`) | 服务端 `p50 = 10 µs` |
| **16 MiB 流式传输 (`c=8`)** | 988 MB/s | 1,614 MB/s | **1,624 MB/s** | 峰值 RSS 仅 `35.9 MB` |
| **跨进程加密网格 (`c=64`)** | — | 14,397 RPS (0 跳) | 12,249 RPS (1 跳) / 11,182 RPS (2 跳) | ML-KEM-768 + Noise + Yamux |

完整复现步骤与交互式 HTML 看板生成方法见 [`bench/README.md`](bench/README.md)。

---

## 架构概览

```text
  Client (HTTP/1.1, H2, H3/QUIC, WS)
         │
         ▼
  ┌─────────────┐  ML-KEM + Noise/Yamux  ┌─────────────┐  ML-KEM + Noise/Yamux  ┌─────────────┐
  │   Ingress   │ ─────────────────────► │    Relay    │ ◄───────────────────── │   Egress    │
  │ (WAF+Cache) │                        │  (Forward)  │   (Outbound Tunnel)    │ (ACL+Proxy) │
  └─────────────┘                        └─────────────┘                        └──────┬──────┘
         ▲                                      ▲                                      │
         │          SpecialFrame / Hop Table    │                                      ▼
         └───────────────────┬──────────────────┘                               Local Backend
                             │
                      ┌──────┴──────┐        Config Push & Pull       ┌─────────────┐
                      │ Maintainer  │ ◄─────────────────────────────► │   Control   │
                      │ (ACME+Logs) │   (Noise + ML-DSA-65 Bundles)   │ (SQLite+UI) │
                      └─────────────┘                                 └─────────────┘
```

关于协议细节、安全模型、路由机制与子系统设计的完整说明，请参阅 [DESIGN.zh-CN.md](DESIGN.zh-CN.md)。

---

## Workspace 结构

| Crate / 目录 | 职责 |
| :--- | :--- |
| [`crates/exposure-core`](crates/exposure-core) | 共享配置结构、ML-DSA-65/HMAC/PoW 密码学原语、线协议帧定义、路由辅助逻辑、分段存储、遥测类型及内嵌前端资源。 |
| [`crates/exposure-link`](crates/exposure-link) | 混合后量子 ML-KEM-768 + Noise XXpsk0 传输加密、Yamux 流多路复用、`HelloFrame` 身份握手、QoS 优先级调度与拥塞监控、主动链路探测。 |
| [`crates/exposure-node`](crates/exposure-node) | 节点运行时，实现 Ingress（HTTP/1.1、H2 与 HTTP/3 QUIC）、Relay、Egress、Maintainer（ACME DNS-01 与遥测）、OWASP CRS WAF、Edge HTTP Cache、Entry Guard、AbuseIPDB 缓存与本地日志。 |
| [`crates/exposure-control`](crates/exposure-control) | 控制面运行时、Topology YAML 编译器、SQLite 持久化、签名配置包分发及 Axum HTTP API / Web UI 服务。 |
| [`crates/exposure-cli`](crates/exposure-cli) | `exposure` CLI 二进制（`init-node`、`init-control`、`node`、`control`、`keygen`、`validate-topology`）及端到端网格集成测试。 |
| [`web`](web) | 原生 HTML/CSS/JS 实现的 Control 管理面板（`web/control`）与 `/cdn-cgi/` PoW 挑战页（`web/challenge`）。 |
| [`bench`](bench) | 独立 Rust 压测驱动器（`bench/driver`）、代理/网格/流媒体基准脚本与交互式 HTML 看板生成器。 |
| [`examples`](examples) | 多节点拓扑配置示例 [`topology.yaml`](examples/topology.yaml)。 |

---

## 运行测试

执行全量单元测试与端到端网格测试：

```bash
cargo test --workspace
```

---

## 许可证

**MIT**
