# Exposure 架构与设计文档

[English](DESIGN.md) | **简体中文**

本文档介绍 **Exposure** 的系统架构、通信协议、安全模型与核心子系统设计。

---

## 1. 设计目标

Exposure 旨在无需源站具备公网 IP 的前提下，在不可信网络中安全地发布内网或 NAT 后的服务，同时保持配置声明式且可验证：

1. **零信任网格链路**：所有节点间连接均通过 混合后量子 **ML-KEM-768 + `Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`** 加密，并基于 ML-DSA-65 身份进行双向认证。
2. **可组合节点角色**：单一 `exposure` 二进制文件可按需启用 **Ingress**、**Relay**、**Egress** 和 **Maintainer** 中的任意角色组合。
3. **NAT 友好连接**：位于 NAT 或防火墙后的节点可主动向公网 Relay 建立持久化出站隧道，公网节点之间则可按需建立连接。
4. **声明式且可校验的拓扑**：集中式 **Control** 控制面将单一 `TopologySpec` 编译为各节点的签名配置包，在部署前捕获路由环路、不可达节点与缺失的 ACL。
5. **边缘侧安全防护**：Ingress 节点内置 Entry Guard，提供 CIDR 过滤、令牌桶限流、TLS/HTTP 指纹评分以及 `/cdn-cgi/` SHA-256 工作量证明（PoW）挑战。
6. **隐私优先的遥测**：会话日志默认使用 HMAC 对客户端 IP 脱敏，并以原子分段文件持久化落盘。

---

## 2. 系统拓扑与节点角色

Exposure 将**数据面（Nodes）**与**控制面（Control）**分离，并通过 **Maintainer** 节点串联证书生命周期管理与全网遥测聚合。

```text
                        ┌───────────────────────────────┐
                        │         Control 控制面        │
                        │  • 拓扑编译器                 │
                        │  • ML-DSA-65 配置包签名         │
                        │  • SQLite 存储与版本回滚      │
                        │  • Axum API 与 Web 管理面板   │
                        └───────────────┬───────────────┘
                                        │ Noise XX + 签名配置包
          ┌─────────────────────────────┼─────────────────────────────┐
          ▼                             ▼                             ▼
  ┌───────────────┐             ┌───────────────┐             ┌───────────────┐
  │ Ingress 节点  │ ──(Mesh)──► │  Relay 节点   │ ◄──(Tunnel)─│  Egress 节点  │
  │ • TLS 与 SNI  │             │ • 多跳转发    │             │ • allow_from  │
  │ • Entry Guard │             │ • 环路/TTL    │             │ • HTTP/WS     │
  │ • Host 匹配   │             │ • 链路探测    │             │ • 健康检查    │
  └───────▲───────┘             └───────▲───────┘             └───────┬───────┘
          │                             │                             │
          │         SpecialFrame（显式跳表路由）                      ▼
          └─────────────────────────────┴──────────────────────── 本地后端服务
                                        │
                                ┌───────┴───────┐
                                │  Maintainer   │
                                │ • ACME DNS-01 │
                                │ • 遥测聚合    │
                                └───────────────┘
```

### 节点角色职责

| 角色 | 职责说明 |
| :--- | :--- |
| **Ingress** | 监听外部 HTTP/1.1、HTTP/2 及可选 **HTTP/3（QUIC/UDP，自动下发 `Alt-Svc`）** 流量，终结 TLS 1.2/1.3（使用从 Maintainer 同步的证书），在 TCP/QUIC 建连前拦截 AutoBan IP，执行 Entry Guard 流水线，匹配规则（`host`、`source_cidrs`），并向 `next_peer`（或拥塞/降级时自动切换到 `fallback_peers`）打开携带 `ServiceTag` 与 `ServiceQos` 的 `Service` 流。 |
| **Relay** | 依据 `ServiceTag -> next_peer` 规则在多跳间转发 `Service` 流，并沿显式跳表转发 `SpecialFrame` 控制/遥测消息。 |
| **Egress** | 终结 `Service` 流，基于 `origin_node_tag` 校验 `allow_from` ACL（除非设置 `allow_any_origin`，否则默认拒绝），向本地后端代理 HTTP/1.1、HTTP/2（`h2`/`h2c`）与 WebSocket 升级请求，并支持本地后端主动健康检查。上游协议由后端配置决定，与客户端请求版本无关：`http1` 强制 HTTP/1.1，`h2` 强制 `h2c` prior-knowledge（TLS 下要求 ALPN 协商为 `h2`），`auto` 在 TLS 后端上使用 ALPN 协商、在明文后端上默认 HTTP/1.1。 |
| **Maintainer** | 管理 ACME DNS-01 证书申请与续期（支持 Cloudflare、阿里云 DNS、通用 Webhook、Exec Hook 或 `self-signed`），分发签名证书包，并聚合各节点的遥测摘要与告警。 |

---

## 3. 链路层（`exposure-link`）

所有节点间及控制面与节点间的通信均运行在 `exposure-link` 之上，在 TCP（`TcpTransport`）上叠加三层协议：

1. **加密传输层（`noise.rs`）**：
   - 采用 混合后量子 **ML-KEM-768 + `Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`** 模式（基于 `snow`）。
   - 提供前向安全性、机密性、完整性及单调递增 Nonce 防重放保护，单帧最大载荷 `MAX_NOISE_PAYLOAD = 65000` 字节（帧上限 65,535 字节）。
2. **身份握手层（`handshake.rs`、`protocol.rs`）**：
   - Noise 握手完成后，双方立即交换 `HelloFrame`，包含 `node_tag`、ML-DSA-65 `public_key`、随机 `nonce`、`timestamp`、`is_control` 标志、可选 `bootstrap_proof`，以及对 `"exposure-hello-v1:{node_tag}:{public_key}:{nonce}:{timestamp}:{is_control}"` 的 ML-DSA-65 签名。
   - 对端校验后回复 `HelloAck`（`accepted`、`authenticated`、`bootstrap_pending`）。
3. **流多路复用层（`mux.rs`）**：
   - 在加密 `NoiseStream` 之上运行 **Yamux**（`yamux::Connection`）。
   - 每条新建 Yamux 流的起始 1 字节为 `StreamKind` 类型标识：
     - `1`（`Service`）：数据面代理流量，前缀为 `ServiceStreamHeader`。
     - `2`（`Special`）：基于跳表路由的控制、配置下发、证书同步与遥测消息（`SpecialFrame`）。
     - `3`（`Probe`）：主动链路健康与延迟探测（`probe.rs`）。
     - `4`（`Bootstrap`）：基于一次性口令的初始节点引导接入。

### 链路模式、QoS 调度与拥塞卸载（`qos.rs`、`manager.rs`）

`LinkManager`（`manager.rs`）为每个对端支持三种连接模式：
- **`on-demand`**：按需拨号，支持多端点 `priority`、`weight` 与拥塞感知加权选择。
- **`tunnel`**：维护持久化出站（或接受入站）连接，使位于 NAT 后的 Egress 或边缘节点可被 Relay 反向触达。
- **`bootstrap`**：节点尚未获取完整签名拓扑前用于首次引导接入的临时链路模式。

每条链路与隧道支持以下调度与监控能力：
- **可配置带宽上限（`max_bandwidth_bps`）**：可选的双向令牌桶限速（不配置或设为 `0` 时不限速），直接作用在加密 `NoiseStream` 传输层之上（`mux.rs`）。
- **四级服务 QoS（`ServiceQos`）**：支持 `low`、`normal`（普通业务默认）、`high` 与 `critical`。控制指令/日志包（`Special`）、主动探测（`Probe`）以及引导流（`Bootstrap`）默认自动使用最高优先级 `critical`，确保控制与遥测流量在高负载时抢占普通业务并绕过低优先级积压队列。
- **负载监控与拥塞 offload**：通过 `LinkStatusSnapshot` 实时上报 `tx_bps`、`rx_bps`、`active_streams` 与 `queued_requests`。当带宽不足引发请求持续积压超过阈值时，链路端点立即进入 `DEGRADED` 状态、输出限流 `WARN` 日志与控制面告警，并自动将部分新增低/普通优先级请求 offload 到同对端的其他健康端点或 `fallback_peers` 备选路径。

---

## 4. 路由与跳表转发

Exposure 采用两套相互独立的路由机制：

### 数据面：`ServiceTag` 路由
- Ingress 规则将入站请求（`host`、`source_cidrs`）映射为 `service_tag`（如 `web@region-a`）与 `next_peer`。
- `ServiceStreamHeader` 携带 `service_tag`、`origin_node_tag`、`ttl`（默认 `16`）、`hop_count`、`request_id`、`client_ip`、`is_tls`、`sni` 及 `protocol`（`http1`、`h2`、`raw-tcp`）。
- 沿途每个 Relay 节点查询 `service_tag`，递减 `ttl`、递增 `hop_count` 并转发至 `next_peer`，直至抵达 Egress 节点。
- Egress 依据 `origin_node_tag`（原始 Ingress 节点）校验 `allow_from`，确保中间 Relay 无法伪造来源身份。

### 控制与维护面：`SpecialFrame` 跳表路由
- `SpecialFrame` 携带显式跳表 `hops: Vec<String>`、`hop_index`、`ttl` 以及 `SpecialPayload`（配置推送、遥测拉取、证书同步、节点发现等）。
- 每个节点将帧转发至 `hops[hop_index + 1]`；响应帧只需反转 `hops` 即可沿对称路径原路返回，从而使 Control 或 Maintainer 无需直连 IP 即可穿过 Relay 触达 NAT 后的节点。

---

## 5. 安全模型与 Entry Guard

### 密码学身份与引导接入
- **节点与控制面密钥**：所有 Node 与 Control 实例均由 ML-DSA-65 密钥对（`aws-lc-rs`，NIST FIPS 204）唯一标识。
- **5 词引导口令**：`exposure init-node` 会生成有效期为 10 分钟的一次性 5 词引导口令。Control 在首次接入时使用由该口令派生的 HMAC `bootstrap_proof` 完成认证，并下发签名后的 `NodeConfig` 与 Control 公钥。
- **签名配置包**：Control 使用 ML-DSA-65 私钥签名 `SignedConfigBundle`，并附带单调递增的 `config_sequence` 以防止降级或未授权的配置注入。

### Ingress Entry Guard（`guard.rs`）
Ingress 上的每个入站 HTTP(S) 请求都会经过 `GuardEngine` 处理：
1. **CIDR 过滤**：依据规则/防护配置中的允许或拒绝 CIDR 列表校验源 IP。
2. **令牌桶限流**：基于命名 `rate_limit_buckets`（`capacity`、`refill_per_sec`、`per_ip`），超限时返回 `429 Too Many Requests` 与 `Retry-After`。
3. **指纹评分（`tls.rs`、`quic_fp.rs`、`collector.js`）**：
   - **TCP TLS 与 HTTP/3 QUIC 被动指纹**：TCP 监听器通过 `peek_client_hello` 提前窥视 ClientHello；HTTP/3 UDP 监听器通过 `QuicSniffUdpSocket`（`quic_fp.rs`）无损旁路窥视 RFC 9001/9369 QUIC Initial 数据报（在按 `orig_dst_cid` 索引的有界 TTL 缓存中重组多包 `CRYPTO` 帧）。
   - **抗扩展乱序指纹**：内嵌 TLS 1.3 ClientHello 指纹（`tls_ja3`，对非 GREASE TLS 扩展 ID 排序以免疫 Chrome/Firefox/`rustls` 的扩展随机化）与 `0x0039` QUIC Transport Parameters 指纹（`quic_fp`，形如 `q1_<12-hex>`，过滤 QUIC GREASE ID `31*N+27` 与单次连接易变 CID/Token）共同输入 `GuardEngine` 评分（`0..100`）；同时 QUIC/H3 评分专门适配 TLS 1.3 仅 3 套标准密码套件的特点，避免误伤正常 H3 浏览器。
   - **非可信 Client-JS 一致性校验**：`collector.js` 同步采集 `next_hop_protocol` 与 `WebTransport`（`wt`）能力；服务端校验协议格式并在非代理直连场景下比对监听器实际 TLS/HTTP/3 能力，仅将矛盾记为咨询性 `proto_spoof`（不影响正常的 `Alt-Svc` 协议升级及 CDN 反代场景）。
4. **人机校验模式（`antibot`）**：
   - `off`：关闭 Guard 评分。
   - `silent`：直接拒绝超过 `reject_threshold` 的请求。
   - `challenge`：将可疑请求重定向至 `/cdn-cgi/`，要求客户端完成 **SHA-256 工作量证明**（`SHA256("{token}:{nonce}")` 满足 `pow_difficulty` 个前导零比特）。
5. **通行 Cookie**：PoW 验证通过后，Ingress 签发 HMAC-SHA256 保护的 `exposure_clearance` Cookie（有效期 `clearance_ttl_secs`，可选通过 `bind_ua` 绑定 User-Agent）。

### OWASP CRS WAF、信誉缓存与边缘 HTTP 缓存（`waf.rs`、`abuseipdb.rs`、`cache.rs`）
- **OWASP CRS WAF（`waf.rs`）**：将请求头、查询参数与请求体规则全部编译为预构建 `RegexSet` 索引，单次扫描即可筛选候选规则再进行精确匹配与异常评分。针对 `multipart/form-data` 上传，二进制分片跳过逻辑会强制保留 `.svg`、`.html`、`.xml`、`.php`、`.jsp`、`.js`、`.sh` 等可执行/标记类扩展名的检查，防止通过伪造图片 MIME 或混入 NUL 字节绕过检测。
- **AbuseIPDB 信誉缓存（`abuseipdb.rs`）**：通过本地有界 TTL 缓存记录阳性与阴性查询结果，避免重复请求在热路径上触发外部 API 调用。
- **边缘 HTTP 缓存与本地直通快路径（`cache.rs`）**：通过无锁内存缓存直接响应可缓存的 `GET`/`HEAD` 请求（支持 `stale-while-revalidate`）。当同一节点同时承担 Ingress 与 Egress 角色时，本地匹配服务会走直接内存转发快路径，跳过网络层 Noise/Yamux 封装开销。

---

## 6. 证书生命周期与 DNS 解析管理（Maintainer）

`Maintainer`（`maintainer.rs`）集中管理 TLS 证书生命周期与 DNS 解析执行：
- 将 **DNS 服务商凭据**（`dns_providers`，支持同一服务商配置多个账号）与 **域名绑定**（`domains`，支持一级及多级域名绑定与最长后缀继承）分离配置，申请证书时自动按域名绑定匹配账号：
  - **Cloudflare** DNS API（未填 `zone_id` 时自动查询）
  - **阿里云 DNS**（Alidns OpenAPI V3）
  - **通用 Webhook**
  - **Exec Hook**（外部脚本或二进制程序）
  - **`self-signed`** 模式（基于 `rcgen`），适用于本地测试与私有网格
- **声明式 DNS 解析自动同步（`DnsSyncReq` / `DnsSyncResp`）**：Control 根据 `domains[*].target_nodes` 与节点的 `external_ips` 生成目标 IPv4/IPv6 解析列表，签发带 ML-DSA-65 签名与防重放 `request_id` 的 `DnsSyncReq` 指令（`POST /api/dns/sync`）下发至 Maintainer；Maintainer 仅使用自身凭据执行，无合法 Control 指令严禁修改 DNS 解析。
- 证书持久化保存在 `acme.storage_dir`，并通过 `SpecialFrame` 流推送至 Ingress 节点。

---

## 7. 控制面与拓扑编译器（`exposure-control`）

Control 控制面（`runtime.rs`、`api.rs`、`db.rs`、`compiler.rs`）提供以下能力：

- **拓扑编译器（`compiler.rs`）**：
  - 解析 `TopologySpec` YAML（`nodes`、`links`、`maintainer_templates`）。
  - 校验图连通性、检测转发环路、验证 `allow_from` ACL 引用有效性，并将 `links` 与 `maintainer_hops` 展开为各节点的 `NodeConfig`。
- **SQLite 持久化（`db.rs`）**：
  - 存储节点注册信息、引导口令、拓扑草稿、历史配置版本快照（支持通过 `/api/config-versions/{id}/rollback` 回滚）、遥测摘要及管理员审计日志。
- **Axum HTTP API 与内嵌 Web UI（`api.rs`、`web/`）**：
  - 使用 HMAC-SHA256 Bearer Token 进行管理员认证（`/api/auth/login`）。
  - 托管内嵌单页 Web 管理面板（`exposure-core::assets`），并提供 `/api/overview`、`/api/nodes`、`/api/topology`、`/api/config-versions`、`/api/passphrases`、`/api/discovery/run`、`/api/telemetry` 与 `/api/audit` 接口。
  - 支持 `active` 与 `standby` 两种 `ControlRole` 模式，备节点会拒绝变更类 API 请求（返回 `409 Conflict`）。

---

## 8. 遥测与分段日志（`logger.rs`、`segment.rs`）

- **采样与 IP 脱敏**：`NodeLogger` 按 `sample_rate` 采样，默认通过 HMAC 对客户端 IP 哈希脱敏（`store_raw_ip: false`）。
- **原子分段写入**：`SegmentWriter<SessionSummary>` 在批次满、定时器触发或收到 `SIGINT`/`SIGTERM` 时原子刷新到磁盘分段文件。
- **分钟级摘要、指纹画像与链路遥测**：按 `(node, minute, service)` 维度聚合 `MinuteSummary` 与 `AlertRecord`，在 Maintainer SQLite 与 Control 查询接口中持久化服务端权威 `tls_ja3`、`quic_fp`、`tls_alpn_h3`、GeoIP 与 AbuseIPDB 画像，并实时汇总 `LinkStatusSnapshot` 带宽与拥塞状态。
