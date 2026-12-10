# Exposure 性能评测方案（与 nginx 对比）

> **实现说明（脚本拆分）**：nginx 基准已从 Exposure 主流程剥离，单独由
> `scripts/run_nginx_baseline.py` 按需运行；`scripts/run_proxy_bench.py` 与
> `scripts/run_prod_scenarios.py` 只测 Exposure，不再要求安装 nginx。
> `scripts/build_dashboard.py` 检测到 `results/proxy/nginx_baseline.json` 时会自动合并 nginx 对比。

目标：给出可复现的数字，回答三个问题：

1. 在**重叠功能**范围内，Exposure 作为反向代理相对 nginx 的开销是多少？
2. Exposure 的加密网格、多跳、Guard/WAF、遥测各自**单独** costs 多少？
3. 在什么负载下出现瓶颈，瓶颈落在代码的哪一段？

非目标：证明"谁全面更快"。Exposure 做的 Noise 加密、Yamux 多跳、TLS/QUIC 被动指纹、PoW 挑战、Ed25519 来源签名，nginx 没有等价实现，这些只报绝对成本，不做优劣判定。

---

## 1. 三层比较口径

| 层 | 内容 | 对比对象 |
|---|---|---|
| L0 重叠能力 | 纯 HTTP 反向代理：H1/H2、TLS、缓存、限流 | nginx（同功能配置） |
| L1 分层成本 | Exposure 内部逐项开关功能，做 A/B 差分 | Exposure 自己 |
| L2 独有能力 | Noise 加密、Yamux 多跳、指纹/antibot、PoW、来源签名、QoS | 只报绝对值，不与 nginx 比 |

最终报告必须按这三层分开呈现，禁止把 L2 的成本算进"nginx 比 Exposure 快 N 倍"的结论。

---

## 2. 环境与固化

### 2.1 版本固化（开始前必做）

当前工作树有未提交改动（`crates/exposure-core/src/config.rs`、`crates/exposure-node/src/{ingress,egress,cache}.rs`、`web/...` 等 10 个文件）。先决定：

```bash
cd /home/arthurzhou/Data/dev/Exposure
git stash push -u -m "bench-baseline"     # 或先提交
git rev-parse HEAD | tee /tmp/bench-commit.txt
git diff --stat > /tmp/bench-diff.txt     # 若坚持用 dirty tree，必须留档
cargo build --release --bin exposure
cp target/release/exposure /tmp/exposure-bench-bin
```

仓库目前**没有 `[profile.*]` 段**，默认 release 即可。如需额外数据点，可另建 `bench-release`（`lto="thin"`、`codegen-units=1`、`panic="abort"`、`strip="symbols"`），但两种 profile 的结果必须分开报告。

### 2.2 机器布局

建议 4 台同规格 VM/容器（或至少绑核隔离）：

| 角色 | 说明 |
|---|---|
| client | wrk2 / k6，CPU 占用必须 < 70% |
| proxy | 轮流跑 nginx 或 Exposure，每轮独占 |
| backend | nginx 静态文件放在 `/dev/shm`，`access_log off`，CPU < 70% |
| control | 可选；Exposure 节点可独立启动（`control_public_key: None`），不强制在线 |

所有机器：同 CPU 型号、同内核参数、关 turbo 或记录、记录 `uname -a`、`lscpu`、`nginx -V`、`curl -V`。

### 2.3 本机现状（2026-11-29 检查）

- 未安装 `nginx`、`wrk2`、`k6`、`perf`；只有 `curl` 和 `target/debug/exposure`。
- 因此本目录只交付方案与配置骨架，不声称已经跑出过数据。
- Arch/CachyOS 上常见安装来源：nginx 官方包、wrk2 走 AUR、k6 走官方仓库、perf 走内核工具包。安装后用 `wrk --version`（wrk2 仍叫 wrk）、`nginx -V` 确认。

### 2.4 HTTP/3 注意

nginx 自 1.25.0 起提供 HTTP/3，但官方 `ngx_http_v3_module` 文档仍标注 experimental；二进制包是否带模块要以 `nginx -V` 输出中的 `--with-http_v3_module` 为准。0-RTT 需要 OpenSSL 3.5.1+。压测时固定同一版本并记录。

---

## 3. 公平性对齐清单

| 变量 | Exposure 侧 | nginx 侧 | 对齐动作 |
|---|---|---|---|
| 上游连接 | **每请求新建 TCP**，见 `crates/exposure-node/src/egress.rs:866` | 可用 upstream keepalive | 跑两组：nginx `keepalive off`（公平对照）与 `on`（nginx 生产最优） |
| 访问日志 | `logger.sample_rate: 0`、`protection.access_log_stdout: false` | `access_log off` | L0 全关；F5 单独打开测开销 |
| Guard / WAF / antibot | `antibot: off`、`waf.mode: off`、限流桶不绑定 | 无等价 | L0 全关，L2 单独测 |
| 缓存 | `cache.enabled: true/false` | `proxy_cache` | 同 TTL、同对象大小、同 vary/ignore_query_string |
| TLS | 同一自签证书、TLS1.3、同密码套件 | 同 | 用 `scripts/make-certs.sh` 生成 |
| 请求模型 | GET 1KB 响应 / GET 16KB / GET 1MB / POST 1KB | 完全同 | wrk2 Lua 脚本固定 |
| 连接模型 | keep-alive 与 `Connection: close` 各一轮 | 同 | 防止连接复用差异污染结果 |
| 负载模型 | 开放环恒定 RPS（wrk2 `-R`） | 同 | 避免协调遗漏；同时跑一次闭环保峰值 |

---

## 4. 测试矩阵

### 4.1 拓扑维度

| 编号 | 路径 | 用途 |
|---|---|---|
| T0 | client → backend | 性能天花板，验证压测机/后端无瓶颈 |
| T1 | client → nginx → backend | 参照基准 |
| T2 | client → Exposure ingress+egress（`next_peer: local`，无 relay） | 代理层净开销；见 `crates/exposure-node/src/forwarder.rs:129` |
| T3 | client → ingress → relay → egress → backend | 1 跳 Noise + Yamux |
| T4 | client → ingress → relay → relay → egress → backend | 2 跳，看线性度 |

### 4.2 协议与特性维度

- 协议：H1 明文、H1+TLS、H2+TLS、H3+TLS、WebSocket。
- 响应体：1 KiB / 16 KiB / 1 MiB；请求体：GET、POST 1 KiB（用于 WAF body 检查路径）。
- 并发：16 / 64 / 256 / 1024 / 4096（或按 T0 结果调整 RPS 阶梯）。
- 特性开关（Exposure 内部 A/B）：
  - F0 全关基线；
  - F1 限流桶；
  - F2 指纹评分 + antibot silent；
  - F3 WAF body 检查；
  - F4 EdgeCache 命中；
  - F5 遥测 `sample_rate: 1.0`。

### 4.3 单轮流程

```
warmup 30s → 采样 60~120s → 冷却 10s → 重复 3~5 次 → 随机化下一组顺序
```

有效性门槛：压测机 CPU < 70%、后端 CPU < 70%、错误率 < 1%、无超时洪泛。

---

## 5. 指标

**主指标**

- 成功 RPS
- p50 / p95 / p99 / p99.9 延迟（ms）
- 延迟膝点（p99 突增前的最大稳定 RPS）
- 错误率 / 超时数

**辅指标**

- proxy 进程 CPU user/sys、RSS、上下文切换、syscall 数
- 网络吞吐、pps、重传率
- 连接数 / 活跃流数
- Exposure：Control `/api/telemetry` 的 `MinuteSummary` 与 `LinkStatusSnapshot`（`tx_bps`、`rx_bps`、`queued_requests`、`congested`）
- nginx：`stub_status` + worker CPU

**归因指标**

统一换算：每请求 CPU 时间 = CPU 秒数 / 成功请求数；每请求 syscall 数 = syscall 总数 / 成功请求数。

---

## 6. 归因公式

```
T2 - T1      = 代理层净开销（规则匹配 + 签名 + duplex + egress 新建连接）
T3 - T2      = 每跳 Noise + Yamux 成本
F1 - F0      = 限流成本
F2 - F0      = 指纹 / antibot 成本
F3 - F0      = WAF body 缓冲成本
F4 - F0      = 缓存命中收益（负值）
F5 - F0      = 遥测成本
H2 - H1      = TLS 成本
H3 - H2      = QUIC/H3 成本
```

若 `T2 - T1` 远大于预期，用 `perf record -F 99 -g -p <proxy-pid>` 生成火焰图定位。

---

## 7. 热点预判（来自代码，压测后重点验证）

| 位置 | 现象 |
|---|---|
| `crates/exposure-node/src/ingress.rs:1746` | 每请求 `cfg.read().await` |
| `crates/exposure-node/src/ingress.rs:2817` | 每请求 `crs.read().await` |
| `crates/exposure-node/src/ingress.rs:3807` | 每请求同步 Ed25519 签名 |
| `crates/exposure-node/src/ingress.rs:2893` | WAF body 缓冲，受信号量限制 |
| `crates/exposure-node/src/tls.rs:304` | ClientHello peek 最多 250ms 轮询；Guard 关闭时应跳过 |
| `crates/exposure-node/src/cache.rs:330` | 全局 `std::sync::Mutex`，高并发可能成为争用点 |
| `crates/exposure-node/src/egress.rs:866` | 每请求新建后端 TCP，相对 nginx 最大的结构性差距 |

候选优化方向（压测确认后再动）：后端连接池、签名缓存/批量、Guard off 时跳过 ClientHello peek、配置读锁改为无锁快照。

---

## 8. 执行顺序

1. 固化版本、生成证书、`cargo build --release`。
2. `scripts/smoke.sh` 确认两条路径都返回 200 且响应体一致。
3. T0 找天花板，确定 RPS 阶梯上限。
4. L0 正式矩阵（T1 vs T2，各协议/报文/并发）。
5. L1 分层 A/B（F0~F5、T2→T4）。
6. `perf` 归因，输出火焰图。
7. 写报告：每组的 CSV 原始结果 + 差值表 + 结论。

---

## 9. 结果记录模板

每次运行写入一行 CSV：

```csv
ts,commit,profile,topology,protocol,tls,body_bytes,rate_target,connections,rps,p50,p95,p99,p99.9,errors,cpu_user,cpu_sys,rss_mb,notes
```

报告结构：

1. 环境快照（commit、nginx -V、CPU、内核）
2. 有效性说明（压测机/后端未饱和）
3. L0 对比表
4. L1 差分表
5. L2 绝对值表
6. 火焰图与瓶颈结论
7. 优化建议与预期收益

---

## 10. 脚本用法

```bash
# 生成自签证书（H3/TLS 场景）
./scripts/make-certs.sh /tmp/exposure-bench/certs

# 启动 nginx 参照组（三选一，同一时刻只跑一个；backend 需在 127.0.0.1:9000）
sudo mkdir -p /tmp/exposure-bench/nginx-fair
nginx -c "$PWD/configs/nginx-proxy-fair.conf" -p /tmp/exposure-bench/nginx-fair

# 冒烟检查
./scripts/smoke.sh http://127.0.0.1:8080/

# 单次压测（需已安装 wrk2，其可执行文件通常叫 wrk）
URL=http://127.0.0.1:8080/ RATE=2000 DURATION=60s WARMUP=30s \
  THREADS=4 CONNS=256 LABEL=t1-h1-1k PROXY_PID=<pid> \
  ./scripts/run-one.sh
```

`run-one.sh` 只保存 wrk2 原始输出与 proxy 进程的 CPU/RSS 采样；汇总成 CSV 的工作留给报告阶段，避免自动解析掩盖异常。
