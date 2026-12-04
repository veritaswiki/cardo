# Cardo (`cardo.wiki`)

> **第一性原理 · 奥卡姆剃刀（如无必要，勿增实体）· 一生二、二生三、八卦正交、三生万物**

---

## 终极三问（What / Why / How）

### What — 这是什么？
**Cardo** 是一个**极致薄、极致集中、模块化可热更新**的个人网络、统一运维与 AI 大连接总体枢纽（Unified Personal Network, Ops & AI Hub）。

它合并并按第一性原理彻底重构了原 `ops-console`（多设备运维与日志控制面）与 `memory-mcp-gateway`（AI MCP 网关），站在 **Cloudflare（公网大枢纽）之后**、**Tailscale（私网互联）与多机自托管服务之前**，成为个人桌面与所有 AI Agent 的**唯一中间层枢纽**：

- **对人**：把每天要打开的十几个网站、项目、AI 工具与多台服务器收口到**一个极度克制精美的枢纽站点**，并统一接管所有服务的脱敏日志。
- **对所有 Agent**：无论是当前还是未来的任意 Agent，只需连接 **Cardo 一个入口**，即可按声明式法则接入被授权的 MCP 工具、模型北向契约、网络拓扑与全服务诊断日志。
- **多租户与零信任身份（`v0.3.0`）**：原生支持多租户 Workspaces 严格隔离、基于角色的 RBAC、作用域受限 PAT（Scoped PATs）、Argon2id 本地账户及 Google / GitHub OAuth 2.0 SSO 单点登录。

> 支持 **Linux (`x86_64`)**、**macOS (`aarch64` / `x86_64`)** 与 **Android (`aarch64` 方案二：零 `VpnService` 本机 `127.0.0.1` 回环引擎 + 三车道出站路由，原生与 Bettbox / Mihomo / sing-box 共存)**。

### Why — 为什么必须做？它解决什么真实痛点？
1. **十几个站点割裂**：每个重度使用 AI 的人每天都要在 Cloudflare、Tailscale、模型网关、双记忆服务、业务项目、VPS 终端之间反复切换。
2. **两座大枢纽之间存在真实断层**：Tailscale 负责设备间加密直连与高速传输，但覆盖不了外部云端 AI；Cloudflare 把公网流量安全送到机器门口，但看不懂 MCP 工具膨胀、客户端请求头怪癖与上游模型变更。
3. **真实生产痛点反复重演**：
   - 记忆服务动辄把 100+ 原始 MCP 工具全量灌入上下文，长输出撑爆窗口；
   - 单个客户端残留不兼容请求头（如 `x-nmem-space-protocol: exact-v1`）即可打挂整条链路；
   - 后端模型 ID/前缀调整导致多条 Agent 会话连环 404 与压缩死锁；
   - 故障与慢请求散落在多台服务器的 `journalctl` 与各自进程日志里，排查全靠黑盒盲猜；
   - 多机配置与多条隧道（端口冲突、配置漂移）维护成本随设备数线性失控。
4. **以何开启**：不从零空画大饼，以 Rust 单二进制微内核为底座，复用并重构原 `ops-console` v1.1.0 的高性能 Rust 探针/脱敏/增量更新工程基因，并吸收 `memory-mcp-gateway` 的认证联邦与 MCP 协议适配能力。

### How — 如何以极简抽象支撑庞大能力？
Cardo 以《周易》「一生二，二生三，八卦定方位，三生万物」的同构思想构建正交微内核架构，让交通四通八达、互不阻塞、单点故障永不扩散：

- **一（极薄微内核 `cardo-kernel`）**：只掌握身份权限仲裁、无锁交通调度、全链路加密与脱敏守卫、模块双槽监管与闲时更新状态机，**不含具体业务硬编码**（目标基础内存 `< 35 MiB RSS`）。
- **二（阴阳双面解耦）**：
  - **阳面（流量与连接面 · 动）**：公私网路由、`ArcSwap` 无锁热切、MCP/模型流式转发、门户直达，零阻塞高吞吐；
  - **阴面（运维与沉淀面 · 静）**：多机探针汇聚、全服务日志接管、声明式配置校验、闲时增量更新与审计回滚。阴阳通过有界异步通道交互，**阴面绝不阻塞阳面 1 微秒交通**。
- **三（三大抽象原语 `cardo-core`）**：无论接入多少网站、节点、隧道或 Agent，内核仅认识 **`Endpoint`（端点）**、**`Policy`（契约法则）**、**`Stream`（交通与日志流）**。
- **八（八大正交能力槽 `cardo-modules`）**：身份联邦、加密脱敏、公网边缘（Cloudflare）、私网互联（Tailscale + 探针）、Agent 闸门（MCP/模型）、总枢纽门户、全服务日志接管、AI 操控面（Cardo MCP）——两两对偶、严格隔离、**单模块双槽热更新**。
- **万物（市场化安全生态）**：模块以 **Ed25519 签名 + SHA-256 + 最小权限 Capability Manifest（默认 Deny-All）+ 沙箱隔离**接入；内核与模块均支持**闲时零感增量更新**（`bsdiff40` + 零活跃连接门禁 + 失败自动回滚）。

---

## 核心文档导航

- 完整架构规范与每模块/每页面「解决什么问题」对照：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 前端顶级审美设计宪法与组件工艺约束：[DESIGN.md](DESIGN.md)
- 分阶段工程实施与蜂群并行开发计划：[docs/PLAN.md](docs/PLAN.md)
- 仓库工程纪律与自动化门禁：[AGENTS.md](AGENTS.md)
- 脱敏配置模板：[cardo.example.yaml](cardo.example.yaml)

---

## 清晰外部边界（零重叠）

| 外部系统 | 定位 | 与 Cardo 的边界 |
| :--- | :--- | :--- |
| **Tailscale** | 设备间 L3/L4 加密互联与直连性能 | **坚决保留、不重造 VPN**；Cardo 感知并编排其暴露面与连通诊断 |
| **Cloudflare** | 公网边缘大枢纽（Tunnel / Access / DNS） | 与其 API/MCP 协同；Cardo 做私网侧小枢纽，不复刻 CF 控制台 |
| **Magpie** | 南向多模型池与订阅引擎 | 保持独立（**严禁触碰 Magpie `agy` 插件**）；Cardo 仅在北向做逻辑别名与硬预算护栏 |
| **Clavis** (`clavis.wiki`) | 身份、密码库与高敏密钥 WebAuthn 审批 | Cardo 不建密码库；后期接 Clavis OIDC IdP 与高危审批回调 |
| **NMEM / OpenViking** | 双记忆真相源 | 保持独立存储与检索；Cardo 负责虚拟 MCP 裁剪、坏头清洗、截断与统一接入 |
| **Lectio / Animus** | 上层应用 / Agent Harness | 通过 Cardo 连接底层网络、模型与记忆 |
| **`norma.wiki`** | 用途未定 | 留白占位，**不与 Cardo 或原 OPS 绑定** |

## License

MIT
