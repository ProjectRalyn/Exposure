(() => {
  "use strict";

  const I18N = {
    en: {
      "nav.arch": "Architecture",
      "nav.nodes": "Node Roles",
      "nav.security": "Mesh & Security",
      "nav.bench": "Benchmarks",
      "nav.start": "Quick Start",

      "hero.badge1": "RUST 2024",
      "hero.title": 'Zero-Trust, Post-Quantum <span class="accent-text">Service Mesh</span> &amp; Edge Proxy',
      "hero.lead": "Exposure publishes internal or NAT-bound services across untrusted networks through composable Ingress, Relay, Egress, and Maintainer nodes—orchestrated by a centralized Control plane with an embedded Web Admin Panel.",
      "hero.ctaPrimary": "Quick Start",
      "hero.ctaDesign": "Architecture & DESIGN.md",
      "hero.ctaReleases": "Releases ↗",

      "term.tabInstall": "Install",
      "term.tabBuild": "Build",
      "term.tabValidate": "Validate",
      "term.copy": "Copy",
      "term.copied": "Copied",
      "term.footLeft": "MIT License · Linux / systemd / Static musl",

      "kpi.cacheLabel": "EDGECACHE HIT (c=64)",
      "kpi.cacheSub": "1.891 ms avg · server p50 = 10 µs",
      "kpi.streamLabel": "16 MiB STREAMING",
      "kpi.streamSub": "Peak RSS 35.9 MB · 1.64x nginx",
      "kpi.slowLabel": "20ms SLOW BACKEND",
      "kpi.slowSub": "Of nginx throughput with full WAF",
      "kpi.wafLabel": "OWASP CRS WAF SCAN",
      "kpi.wafSub": "Precompiled RegexSet + EvilPot",

      "arch.kicker": "SYSTEM TOPOLOGY",
      "arch.title": "Multi-Hop Zero-Trust Architecture",
      "arch.desc": "Control compiles declarative YAML into ML-DSA-65 signed bundles. Nodes communicate over hybrid post-quantum Yamux tunnels across TCP, TLS, HTTP/2, WebSocket, QUIC, or Unix sockets.",
      "arch.tabSys": "System Architecture",
      "arch.tabLink": "Link Protocol Stack",
      "arch.tabPipe": "Request Pipeline",

      "nodes.kicker": "EXPOSURE-NODE",
      "nodes.title": "Four Composable Node Roles",
      "nodes.desc": "Run each role independently or co-locate them in a single binary. When Ingress and Egress share a node, traffic takes a zero-copy local fast path.",
      "nodes.ingress": "Terminates HTTP/1.1, HTTP/2, HTTP/3 (QUIC/UDP with Alt-Svc), and L4 TCP/SNI/PROXYv2. Runs AutoBan at accept, Entry Guard, OWASP CRS WAF, and lock-free EdgeCache.",
      "nodes.relay": "Multi-hop stream forwarding with TTL & hop-tracking loop prevention, health/congestion-aware peer selection, and automatic DEGRADED path offload.",
      "nodes.egress": "Enforces origin allow_from ACLs (default deny) and proxies HTTP/1.1, HTTP/2 (h2/h2c), WebSockets, and L4 TCP to local backends with pooling & health checks.",
      "nodes.maintainer": "Automates ACME DNS-01 certificates (Cloudflare, Aliyun DNS, Webhook, Exec Hook, self-signed), executes Control-signed DNS syncs, and aggregates telemetry.",

      "sec.kicker": "DEFENSE IN DEPTH",
      "sec.title": "Post-Quantum Mesh, Edge Guard & Control Plane",
      "sec.linkTitle": "Post-Quantum Transport (exposure-link)",
      "sec.link1": "Hybrid ML-KEM-768 + Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s encryption over TCP, TLS, HTTP/2, WebSocket, QUIC, and Unix sockets.",
      "sec.link2": "Mutual ML-DSA-65 identity auth with signed HelloFrame nonces, timestamps, and Noise channel binding.",
      "sec.link3": "Yamux multiplexing with per-link bandwidth caps and 4-tier QoS (low / normal / high / critical).",
      "sec.wafTitle": "Entry Guard, OWASP CRS WAF & EvilPot",
      "sec.waf1": "Permutation-resistant TLS ClientHello (tls_ja3) and passive QUIC (quic_fp) fingerprinting with /cdn-cgi/ SHA-256 Proof-of-Work challenges.",
      "sec.waf2": "Precompiled RegexSet OWASP CRS WAF (off / monitor / block / evilpot) with multipart upload hardening.",
      "sec.waf3": "Embedded EvilPot honeypot & tarpit engine plus CIDR filtering, GeoBlock, token-bucket rate limits, and AbuseIPDB caching.",
      "sec.ctrlTitle": "Centralized Control Plane & Web UI",
      "sec.ctrl1": "Compiles Topology YAML into per-node ML-DSA-65 signed bundles with compile-time loop, ACL, and reachability checks.",
      "sec.ctrl2": "SQLite persistence, versioned config diff & rollback, audit logs, and active/standby high availability.",
      "sec.ctrl3": "Dependency-free embedded Web Admin Panel with light/dark themes and multi-language i18n.",
      "sec.telTitle": "Privacy-Aware Telemetry",
      "sec.tel1": "Sampled session logging with HMAC-hashed client IPs by default (store_raw_ip: false).",
      "sec.tel2": "Atomic disk segments with per-hop latency breakdowns and minute-level service summaries.",
      "sec.tel3": "Real-time node health, link congestion metrics, and security event timelines in the Control Panel.",

      "bench.kicker": "PERFORMANCE",
      "bench.title": "Measured Benchmarks vs. nginx 1.22.1",
      "bench.desc": "2 vCPU (Intel Xeon Platinum 8481C), 7.8 GiB RAM, Linux 6.12, rustc 1.100.1, HTTP/1.1 Keep-Alive, 1 KiB payload, 0 errors. Exposure Full enables Entry Guard, OWASP CRS WAF, EdgeCache, and telemetry.",
      "bench.colScenario": "Scenario",
      "bench.colNotes": "Notes",
      "bench.n1": "Single-request p50",
      "bench.n2": "0ms loopback backend",
      "bench.n3": "WAF body scan p50 = 7 µs",
      "bench.n4": "97.6%–97.9% of nginx",
      "bench.n5": "Server-side p50 = 10 µs",
      "bench.n6": "Peak RSS 35.9 MB",
      "bench.repro": "Reproduce locally or generate the interactive HTML dashboard via",

      "start.kicker": "DEPLOY IN MINUTES",
      "start.title": "Quick Start & Workspace Layout",
      "start.step1": "1. INIT NODE & CONTROL",
      "start.step2": "2. RUN & ACCESS PANEL",

      "crate.core": "Config schemas, ML-DSA-65/HMAC/PoW crypto, wire frames, routing helpers, segmented storage, and embedded web assets.",
      "crate.link": "Hybrid ML-KEM-768 + Noise XXpsk0, multi-transport links, Yamux multiplexing, HelloFrame handshake, QoS & offload.",
      "crate.node": "Ingress (H1/H2/H3/L4), Relay, Egress, Maintainer, OWASP CRS WAF, EvilPot, EdgeCache, and Entry Guard.",
      "crate.control": "Control plane runtime, Topology compiler, SQLite persistence, signed bundle distribution, and Axum API.",
      "crate.cli": "Unified exposure CLI (init-node, init-control, node, control, keygen, validate-topology) and E2E tests.",
      "crate.web": "Vanilla HTML/CSS/JS frontend for the Control Admin Panel, /cdn-cgi/ PoW Challenge, and interception pages."
    },
    zh: {
      "nav.arch": "系统架构",
      "nav.nodes": "节点角色",
      "nav.security": "网格与安全",
      "nav.bench": "性能基准",
      "nav.start": "快速开始",

      "hero.badge1": "RUST 2024",
      "hero.title": '零信任、后量子加密 <span class="accent-text">服务网格</span> 与边缘反向代理',
      "hero.lead": "Exposure 通过可组合的 Ingress、Relay、Egress 和 Maintainer 节点，在不可信网络中安全发布内网或 NAT 后的服务，并由内置 Web 管理面板的集中式 Control 控制面统一编排。",
      "hero.ctaPrimary": "快速开始",
      "hero.ctaDesign": "系统架构与 DESIGN.md",
      "hero.ctaReleases": "下载 Release ↗",

      "term.tabInstall": "一键安装",
      "term.tabBuild": "源码构建",
      "term.tabValidate": "校验拓扑",
      "term.copy": "复制",
      "term.copied": "已复制",
      "term.footLeft": "MIT 协议 · Linux / systemd / 静态 musl",

      "kpi.cacheLabel": "EDGECACHE 缓存命中 (c=64)",
      "kpi.cacheSub": "平均延迟 1.891 ms · 服务端 p50 = 10 µs",
      "kpi.streamLabel": "16 MiB 流式转发",
      "kpi.streamSub": "峰值内存 35.9 MB · 1.64x nginx",
      "kpi.slowLabel": "20ms 慢后端场景",
      "kpi.slowSub": "全量开启 WAF 下仍达 nginx 吞吐的 97.9%",
      "kpi.wafLabel": "OWASP CRS WAF 扫描",
      "kpi.wafSub": "预编译 RegexSet + EvilPot 蜜罐引擎",

      "arch.kicker": "SYSTEM TOPOLOGY",
      "arch.title": "多跳零信任系统架构",
      "arch.desc": "Control 将声明式 YAML 编译为 ML-DSA-65 签名配置包。节点间基于混合后量子 Yamux 隧道通信，支持 TCP、TLS、HTTP/2、WebSocket、QUIC 与 Unix Socket。",
      "arch.tabSys": "系统架构",
      "arch.tabLink": "链路协议栈",
      "arch.tabPipe": "请求处理流水线",

      "nodes.kicker": "EXPOSURE-NODE",
      "nodes.title": "四种可组合的节点角色",
      "nodes.desc": "可独立部署，也可在同一二进制进程中自由组合。当 Ingress 与 Egress 共置同一节点时，流量自动走零拷贝本地快路径。",
      "nodes.ingress": "终结 HTTP/1.1、HTTP/2、HTTP/3 (QUIC/UDP + Alt-Svc) 与 L4 TCP/SNI/PROXYv2；建连阶段执行 AutoBan、Entry Guard、OWASP CRS WAF 与无锁 EdgeCache。",
      "nodes.relay": "支持多跳流转发，内置 TTL 与跳数防环路机制、基于健康度与拥塞负载的多路径选择，以及 DEGRADED 路径自动分流。",
      "nodes.egress": "强制校验源站 allow_from 访问控制（默认拒绝），通过连接池向本地后端代理 HTTP/1.1、HTTP/2 (h2/h2c)、WebSocket 与 L4 TCP。",
      "nodes.maintainer": "自动化 ACME DNS-01 证书签发续期（Cloudflare、阿里云 DNS、Webhook、Exec Hook、自签名），执行 Control 签名的 DNS 同步并聚合遥测。",

      "sec.kicker": "DEFENSE IN DEPTH",
      "sec.title": "后量子传输、边缘防护与控制面",
      "sec.linkTitle": "后量子多传输层加密 (exposure-link)",
      "sec.link1": "基于 ML-KEM-768 + Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s 混合加密，承载于 TCP、TLS、HTTP/2、WebSocket、QUIC 与 Unix Socket。",
      "sec.link2": "通过带随机数、时间戳与 Noise 通道绑定的 HelloFrame 实现双向 ML-DSA-65 身份认证。",
      "sec.link3": "Yamux 多路复用配合按链路带宽上限与四级 QoS 优先级调度（low / normal / high / critical）。",
      "sec.wafTitle": "Entry Guard、OWASP CRS WAF 与 EvilPot",
      "sec.waf1": "乱序免疫的 TLS ClientHello (tls_ja3) 与被动 QUIC (quic_fp) 指纹评分，配合 /cdn-cgi/ SHA-256 工作量证明 (PoW) 挑战。",
      "sec.waf2": "预编译 RegexSet OWASP CRS WAF（off / monitor / block / evilpot），支持 multipart 上传防伪造加固。",
      "sec.waf3": "内置 EvilPot 蜜罐与焦油坑引擎，集成 CIDR 黑白名单、GeoBlock、令牌桶限流与 AbuseIPDB 信誉缓存。",
      "sec.ctrlTitle": "集中式控制面与 Web 管理面板",
      "sec.ctrl1": "将声明式 Topology YAML 编译为节点级 ML-DSA-65 签名配置包，编译期自动校验环路、ACL 与可达性。",
      "sec.ctrl2": "基于 SQLite 持久化状态，支持配置版本对比与回滚、审计日志与 Active/Standby 高可用。",
      "sec.ctrl3": "零前端框架依赖的内置 Web 管理面板，原生支持明暗主题与多语言切换。",
      "sec.telTitle": "隐私友好的遥测系统",
      "sec.tel1": "支持采样会话日志，默认对客户端 IP 进行 HMAC 哈希脱敏（store_raw_ip: false）。",
      "sec.tel2": "原子磁盘分段写入，提供逐跳延迟拆解与分钟级服务摘要。",
      "sec.tel3": "在控制面板中实时展示节点健康度、链路拥塞指标与安全拦截时间线。",

      "bench.kicker": "PERFORMANCE",
      "bench.title": "实测性能基准（对比 nginx 1.22.1）",
      "bench.desc": "测试环境：2 vCPU (Intel Xeon Platinum 8481C)、7.8 GiB RAM、Linux 6.12、rustc 1.100.1，HTTP/1.1 Keep-Alive，1 KiB 载荷，0 错误。Exposure Full 开启 Entry Guard、OWASP CRS WAF、EdgeCache 与遥测。",
      "bench.colScenario": "测试场景",
      "bench.colNotes": "说明",
      "bench.n1": "单请求 p50 延迟",
      "bench.n2": "0ms 本地回环后端",
      "bench.n3": "WAF 请求体扫描 p50 = 7 µs",
      "bench.n4": "达到 nginx 吞吐的 97.6%–97.9%",
      "bench.n5": "服务端处理 p50 = 10 µs",
      "bench.n6": "峰值内存 RSS 35.9 MB",
      "bench.repro": "如需本地复现或生成交互式 HTML 报告，请参阅",

      "start.kicker": "DEPLOY IN MINUTES",
      "start.title": "快速开始与工作区结构",
      "start.step1": "1. 初始化节点与控制面",
      "start.step2": "2. 启动服务并打开管理面板",

      "crate.core": "配置 Schema、ML-DSA-65/HMAC/PoW 密码学原语、线缆协议帧、路由辅助、分段存储与内置 Web 资源。",
      "crate.link": "ML-KEM-768 + Noise XXpsk0 混合加密、多传输层链路、Yamux 多路复用、HelloFrame 握手与 QoS 分流。",
      "crate.node": "节点运行时：Ingress (H1/H2/H3/L4)、Relay、Egress、Maintainer、OWASP CRS WAF、EvilPot 与 EdgeCache。",
      "crate.control": "控制面运行时、Topology 编译器、SQLite 持久化、签名配置分发与 Axum HTTP API。",
      "crate.cli": "统一 CLI 入口（init-node、init-control、node、control、keygen、validate-topology）与端到端测试。",
      "crate.web": "零依赖原生 HTML/CSS/JS 前端：Control 管理面板、/cdn-cgi/ PoW 挑战页与拦截提示页。"
    }
  };

  const COMMANDS = {
    install: {
      raw: "curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash",
      html: `<span class="cmd-comment"># One-line Linux systemd installer (SHA256 verified)</span>\n<span class="cmd-prompt">$</span> curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash`
    },
    build: {
      raw: "cargo build --release --bin exposure",
      html: `<span class="cmd-comment"># Build release binary (Rust 2024 + Node.js & pnpm)</span>\n<span class="cmd-prompt">$</span> cargo build --release --bin exposure`
    },
    validate: {
      raw: "./target/release/exposure validate-topology --file examples/topology.yaml",
      html: `<span class="cmd-comment"># Validate declarative Topology YAML before deploy</span>\n<span class="cmd-prompt">$</span> ./target/release/exposure validate-topology --file examples/topology.yaml`
    }
  };

  const DIAGRAMS = {
    architecture: { src: "./assets/architecture.svg", caption: "assets/architecture.svg" },
    "link-stack": { src: "./assets/link-stack.svg", caption: "assets/link-stack.svg" },
    "request-pipeline": { src: "./assets/request-pipeline.svg", caption: "assets/request-pipeline.svg" }
  };

  let currentLang = localStorage.getItem("exposure_pages_lang") ||
    (navigator.language && navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en");
  let currentTheme = localStorage.getItem("exposure_pages_theme") || "dark";
  let currentCmd = "install";

  function applyTheme(theme) {
    currentTheme = theme;
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("exposure_pages_theme", theme);
    const icon = document.getElementById("theme-icon");
    const label = document.getElementById("theme-label");
    if (icon) icon.textContent = theme === "dark" ? "☀" : "☾";
    if (label) {
      if (currentLang === "zh") {
        label.textContent = theme === "dark" ? "浅色" : "深色";
      } else {
        label.textContent = theme === "dark" ? "Light" : "Dark";
      }
    }
  }

  function applyLang(lang) {
    currentLang = lang;
    localStorage.setItem("exposure_pages_lang", lang);
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    const dict = I18N[lang] || I18N.en;

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (dict[key]) el.textContent = dict[key];
    });

    document.querySelectorAll("[data-i18n-html]").forEach((el) => {
      const key = el.getAttribute("data-i18n-html");
      if (dict[key]) el.innerHTML = dict[key];
    });

    const btnLang = document.getElementById("btn-lang");
    if (btnLang) btnLang.textContent = lang === "zh" ? "EN" : "中文";
    applyTheme(currentTheme);
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = (I18N[currentLang] && I18N[currentLang]["term.copied"]) || "Copied";
      setTimeout(() => {
        btn.textContent = prev;
      }, 1400);
    } catch {
      // Fallback ignored if clipboard permission is unavailable
    }
  }

  document.getElementById("btn-theme")?.addEventListener("click", () => {
    applyTheme(currentTheme === "dark" ? "light" : "dark");
  });

  document.getElementById("btn-lang")?.addEventListener("click", () => {
    applyLang(currentLang === "en" ? "zh" : "en");
  });

  document.querySelectorAll("[data-cmd-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-cmd-tab");
      if (!COMMANDS[key]) return;
      currentCmd = key;
      document.querySelectorAll("[data-cmd-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const pre = document.getElementById("terminal-code");
      if (pre) pre.innerHTML = COMMANDS[key].html;
    });
  });

  document.getElementById("btn-copy-cmd")?.addEventListener("click", (e) => {
    copyText(COMMANDS[currentCmd].raw, e.currentTarget);
  });

  document.querySelectorAll(".copy-block").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) copyText(target.textContent || "", btn);
    });
  });

  document.querySelectorAll("[data-diagram]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-diagram");
      const item = DIAGRAMS[key];
      if (!item) return;
      document.querySelectorAll("[data-diagram]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const img = document.getElementById("diagram-img");
      const cap = document.getElementById("diagram-caption");
      if (img) img.src = item.src;
      if (cap) cap.textContent = item.caption;
    });
  });

  applyLang(currentLang);
})();
