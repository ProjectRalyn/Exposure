# Exposure 架构与设计文档

[English](DESIGN.md) | **简体中文**

本文档介绍 **Exposure** 的系统架构、通信协议、安全模型与核心子系统设计。

---

## 1. 设计目标

Exposure 旨在无需源站具备公网 IP 的前提下，在不可信网络中安全发布内网或 NAT 后的服务，同时保持配置声明式且可验证：

1. **零信任网格链路**：所有节点间连接均采用混合后量子 **ML-KEM-768 + `Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`** 加密，并基于 **ML-DSA-65** 身份进行双向认证。
2. **可组合节点角色**：单一 `exposure` 二进制文件可按需启用 **Ingress**、**Relay**、**Egress** 和 **Maintainer** 中的任意角色组合。
3. **NAT 友好的多传输层连接**：位于 NAT 或防火墙后的节点可通过 TCP、TLS、HTTP/2、WebSocket、QUIC 或 Unix Socket 向公网 Relay 建立持久化出站隧道，公网节点之间则可按需建连。
4. **声明式且可校验的拓扑**：集中式 **Control** 控制面将 `TopologySpec` 编译为各节点的签名配置包，在部署前捕获路由环路、不可达节点与缺失的 ACL。
5. **边缘侧纵深防护**：Ingress 节点集成 Entry Guard（CIDR、GeoBlock、令牌桶限流、TLS/QUIC 指纹评分、`/cdn-cgi/` SHA-256 PoW）、OWASP CRS WAF 与内置 **EvilPot** 蜜罐/焦油坑引擎。
6. **隐私优先的遥测**：会话日志默认使用 HMAC 对客户端 IP 脱敏，并以原子分段文件持久化落盘。

---

## 2. 系统拓扑与节点角色

Exposure 将**数据面（Nodes）**与**控制面（Control）**分离，并通过 **Maintainer** 节点串联证书生命周期管理与全网遥测聚合。

<p align="center">
  <img src="assets/architecture.svg" alt="Exposure 系统架构" width="100%" />
</p>

### 节点角色职责

| 角色 | 职责说明 |
| :--- | :--- |
| **Ingress** | 监听外部 HTTP/1.1、HTTP/2、可选 HTTP/3（QUIC/UDP，`Alt-Svc`）以及 **L4 TCP/SNI**（`l4_tcp: true`，可选 PROXYv2）流量；在 TCP/QUIC 建连阶段拦截 AutoBan IP，执行 Entry Guard 与 WAF 流水线，匹配规则（`host`、`source_cidrs`），并向 `next_peer`（拥塞/降级时自动切换至 `fallback_peers`）打开携带 `ServiceTag` 与 `ServiceQos` 的 `Service` 流。 |
| **Relay** | 依据 `ServiceTag -> next_peer` 规则在多跳间转发 `Service` 流，并沿显式跳表转发 `SpecialFrame` 控制/遥测消息。 |
| **Egress** | 终结 `Service` 流，基于 `origin_node_tag` 校验 `allow_from` ACL（除非设置 `allow_any_origin`，否则默认拒绝），向本地后端代理 HTTP/1.1、HTTP/2（`h2`/`h2c`）、WebSocket 升级与 L4 TCP，并执行主动健康检查。上游 HTTP 协议由后端配置决定（`http1`、`h2`/`h2c` 或 `auto` ALPN），与客户端请求版本无关。 |
| **Maintainer** | 管理 ACME DNS-01 证书签发与续期（Cloudflare、阿里云 DNS、Webhook、Exec Hook 或 `self-signed`），执行 Control 签名的 DNS A/AAAA 同步，分发签名证书包并聚合节点遥测数据。 |

---

## 3. 链路层（`exposure-link`）

所有节点间与控制面通信均运行在 `exposure-link` 之上：

<p align="center">
  <img src="assets/link-stack.svg" alt="exposure-link 协议栈" width="100%" />
</p>

1. **多传输层与 NAT 隧道（`transport/`）**：支持 `tcp`、`tls`、`h2`（HTTP/2）、`ws`（WebSocket）、`quic` 与 `unix` 传输层，可按对端配置为 `on-demand`、`tunnel`（用于 NAT 穿透的持久化出/入站连接）或 `bootstrap` 模式。
2. **加密传输（`noise.rs`）**：采用混合后量子 **ML-KEM-768 + `Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`**（基于 `snow`），提供前向安全性、完整性与单调递增随机数防重放保护，分片上限 65,535 字节（`MAX_NOISE_PAYLOAD = 65000`）。
3. **身份握手（`handshake.rs`、`protocol.rs`）**：双方交换携带 `node_tag`、ML-DSA-65 `public_key`、`nonce`、`timestamp`、`is_control` 与可选 `bootstrap_proof` 的 `HelloFrame`，对 `"exposure-hello-v1:{node_tag}:{public_key}:{nonce}:{timestamp}:{is_control}"` 进行 ML-DSA-65 签名并与 Noise 握手哈希绑定，对端返回 `HelloAck`。
4. **流多路复用与 QoS（`mux.rs`、`qos.rs`、`manager.rs`）**：在 `NoiseStream` 上运行 **Yamux**，复用 4 种 `StreamKind`：
   - `1`（`Service`）：携带 `ServiceStreamHeader` 的数据面代理流量。
   - `2`（`Special`）：沿显式跳表路由的控制、配置推送、证书同步与遥测消息（`SpecialFrame`）。
   - `3`（`Probe`）：主动链路健康与 RTT 探测（`probe.rs`）。
   - `4`（`Bootstrap`）：基于一次性口令的节点初始引导链路。
   - 支持令牌桶 `max_bandwidth_bps` 限速、4 级 `ServiceQos`（`low` / `normal` / `high` / `critical`，其中 `Special`/`Probe`/`Bootstrap` 默认为 `critical`），以及积压时自动标记 `DEGRADED` 并向健康备选端点或 `fallback_peers` 分流。

---

## 4. 路由与跳表转发

- **数据面（`ServiceTag` 路由）**：Ingress 将请求映射为 `service_tag` 与 `next_peer`。`ServiceStreamHeader` 携带 `service_tag`、`origin_node_tag`、`ttl`（默认 `16`）、`hop_count`、`request_id`、`client_ip`、`is_tls`、`sni` 与 `protocol`。Relay 逐跳递减 `ttl`、递增 `hop_count` 并转发至 `next_peer`。Egress 依据 `origin_node_tag` 校验 `allow_from`，防止中间 Relay 伪造来源。
- **控制与维护面（`SpecialFrame` 跳表）**：`SpecialFrame` 携带显式 `hops: Vec<String>`、`hop_index`、`ttl` 与 `SpecialPayload`。响应只需反转 `hops` 即可沿对称路径返回，使 Control 或 Maintainer 无需直连 IP 即可穿透 Relay 访问 NAT 后节点。

---

## 5. 安全模型、Entry Guard 与 WAF

<p align="center">
  <img src="assets/request-pipeline.svg" alt="Ingress 边缘安全与路由流水线" width="100%" />
</p>

### 密码学身份与引导注册
- **密钥体系**：每个 Node 与 Control 均使用 **ML-DSA-65** 密钥对（`aws-lc-rs`，NIST FIPS 204）标识身份。
- **5 词引导口令**：`exposure init-node` 生成有效期 10 分钟的一次性 5 词口令；Control 据此派生 HMAC `bootstrap_proof` 完成首次鉴权并下发签名 `NodeConfig`。
- **签名配置包**：Control 使用 ML-DSA-65 签名 `SignedConfigBundle`，并内嵌单调递增的 `config_sequence` 防止降级或未授权注入。

### Ingress Entry Guard（`guard.rs`、`tls.rs`、`quic_fp.rs`、`collector.js`）
1. **CIDR 与 GeoBlock 过滤**：按规则/模板的黑白名单 CIDR 及可复用 **GeoBlock** 策略过滤源 IP。
2. **令牌桶限流**：命名 `rate_limit_buckets` 耗尽时返回 `429 Too Many Requests` 与 `Retry-After`。
3. **AbuseIPDB 信誉缓存（`abuseipdb.rs`）**：在本地有界 TTL 缓存中记录 IP 信誉（含干净 IP 负缓存），命中高风险时可执行 `monitor`、`challenge`、`block` 或 `evilpot`。
4. **TLS 与 QUIC 指纹评分**：TCP 监听窥探原始 ClientHello（`tls_ja3`，对非 GREASE 扩展排序以免疫乱序）；HTTP/3 UDP 监听通过 `QuicSniffUdpSocket` 被动解析 RFC 9001/9369 QUIC Initial 包（`quic_fp`）。结合 `collector.js` 上报的 `next_hop_protocol`、`WebTransport` 及浏览器信号进行 `0..100` 评分。
5. **Anti-Bot 与 PoW 通行证**：支持 `off`、`silent`（超 `reject_threshold` 直接拒绝）与 `challenge`（跳转 `/cdn-cgi/` 完成 SHA-256 PoW 并签发可选绑定 UA/IP 前缀的 HMAC-SHA256 `exposure_clearance` Cookie）。

### OWASP CRS WAF、EvilPot 与 Edge Cache（`waf.rs`、`honeypot.rs`、`cache.rs`）
- **OWASP CRS WAF**：将请求头、查询参数与请求体规则编译为 `RegexSet` 索引，单遍预筛后精确匹配与异常评分；`multipart/form-data` 上传加固会拦截伪装为二进制 MIME 的脚本/标记扩展名。
- **EvilPot 蜜罐（`honeypot.rs`）**：当 `waf.mode: evilpot`（或 AbuseIPDB 触发 `evilpot`）时，命中的攻击流量会被分流至内置诱捕、焦油坑与漏洞利用行为分析引擎。
- **Edge HTTP Cache 与本地快路径**：无锁内存缓存支持 `stale-while-revalidate`；当 Ingress 与 Egress 共置同一节点时，流量绕过 Noise/Yamux 封帧走本地直通快路径。

---

## 6. 证书与 DNS 生命周期（Maintainer）

`Maintainer`（`maintainer.rs`、`acme.rs`）将 **DNS 服务商账号（`dns_providers`）** 与 **域名绑定（`domains`，支持最长后缀继承）** 解耦：
- 支持 **Cloudflare**、**阿里云 DNS**（支持分线路 `line_routes`）、**Webhook**、**Exec Hook** 与 **`self-signed`**（`rcgen`）。
- **声明式 DNS A/AAAA 同步（`POST /api/dns/sync`）**：Control 根据 `target_nodes` 与 `external_ips` 计算目标解析记录，向主 Maintainer 发送 ML-DSA-65 签名且防重放的 `DnsSyncReq`。
- 签发与续期的证书持久化于 `acme.storage_dir`，并通过 `SpecialFrame` 推送到 Ingress 节点。

---

## 7. 控制面与遥测系统（`exposure-control`、`logger.rs`）

- **拓扑编译器（`compiler.rs`）**：解析 `TopologySpec` YAML，校验连通性、环路、`allow_from` ACL，并将链路与 `maintainer_hops` 展开为各节点 `NodeConfig`。
- **SQLite 持久化与 Web UI（`db.rs`、`api.rs`、`web/`）**：存储节点注册、口令、拓扑草稿、支持回滚的配置快照（`/api/config-versions/{id}/rollback`）、审计日志与 `active`/`standby` 角色状态；内置 Web 管理面板采用 HMAC-SHA256 Bearer 鉴权。
- **隐私友好遥测（`logger.rs`、`segment.rs`）**：`NodeLogger` 按 `sample_rate` 采样（安全事件与 5xx 豁免采样）并默认对客户端 IP 进行 HMAC 脱敏（`store_raw_ip: false`），将含逐跳延迟拆解的 `SessionSummary` 批量写入原子磁盘分段，并在 Maintainer SQLite 中汇总分钟级摘要与 `FingerprintObservation` 记录。
