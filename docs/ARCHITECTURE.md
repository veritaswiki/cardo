# Cardo 架构规范（`docs/ARCHITECTURE.md`）

> 本文档严格遵守 **终极三问（What / Why / How）**、**第一性原理** 与 **奥卡姆剃刀（如无必要，勿增实体）**。每一个抽象层、每一个模块槽、每一页 UI 均明确标注其解决的真实问题与不可逾越的边界。

---

## 1. 架构总哲学：一生二，二生三，八卦正交，三生万物

Cardo 的目标看似矛盾——**控制范围极广（网络、多机运维、全服日志、所有项目门户、所有 Agent 大连接），但内核必须极致薄、极致集中、极致安全、超高性能且低占用**。

解决这一矛盾的唯一正道不是“堆砌大泥球”，而是**同构正交微内核**：

```text
                    ┌──────────────────────────────────────────┐
                    │         万物：市场化热插拔模块生态          │
                    │  (Ed25519 签名 · Capability 沙箱 · 热更新) │
                    └─────────────────────┬────────────────────┘
                                          │ 标准 Trait / WIT 契约
        ┌─────────────────────────────────┴─────────────────────────────────┐
        │                       八卦：8 个正交能力槽                         │
        │  [乾]Identity  [坤]VaultRef  [震]Ingress   [巽]Mesh               │
        │  [坎]AiPipe    [离]Portal    [艮]Ledger    [兑]ControlMcp         │
        └──────────────────┬─────────────────────────────┬──────────────────┘
                           │                             │
        ┌──────────────────▼───────────┐   ┌─────────────▼──────────────────┐
        │   阳面（Data / Ingress · 动） │   │   阴面（Control / Ops · 静）   │
        │  无锁路由 · MCP/模型流式转发   │◄═►│  探针汇聚 · 全服日志 · 闲时更新 │
        │  门户直达 · 协议与请求头清洗   │   │  声明式校验 · 审计与原子回滚    │
        └──────────────────┬───────────┘   └─────────────┬──────────────────┘
                           └──────────────┬──────────────┘
                                          ▼
        ┌───────────────────────────────────────────────────────────────────┐
        │             三才：三大统一原语（crates/cardo-core）                │
        │        Endpoint（端点） · Policy（法则） · Stream（流）            │
        └─────────────────────────────────┬─────────────────────────────────┘
                                          ▼
        ┌───────────────────────────────────────────────────────────────────┐
        │           太极一：极薄集中微内核（crates/cardo-kernel）            │
        │   监听与 TLS · 权限仲裁 · ArcSwap 路由 · Redact 脱敏 · 闲时切换器   │
        └───────────────────────────────────────────────────────────────────┘
```

### 1.1 一（太极 · Microkernel）：为什么极致薄又极致集中？
- **解决什么问题**：避免把几十种第三方服务（Cloudflare、Tailscale、Magpie、NMEM、OpenViking、Docker、systemd…）的胶水逻辑塞进主干导致一处改动拖垮全局。
- **职责极简锁死**：`cardo-kernel` 只管 5 件永不过时的底座事：
  1. 网络监听与连接生命周期追踪（精确计数活跃长连接 `active_streams: AtomicUsize`，供闲时更新与优雅排空）；
  2. 不可绕过的认证仲裁与 Capability 权限检查；
  3. `ArcSwap` 无锁配置与路由快照热切；
  4. 强制 `cardo_core::redact` 全链路脱敏出口；
  5. 模块双槽生命周期监管与闲时增量自更新状态机。

### 1.2 二（阴阳 · Dual Planes）：为什么交通永远畅通无阻塞？
- **阳面（流量与连接面 · 动）**：处理 HTTP/HTTPS/SSE/Streamable HTTP 转发、MCP 策略拦截、逻辑模型代理、门户直达。全程内存读（`ArcSwap` 无锁快照），不查 SQLite、不跑外部子进程、不写同步磁盘。
- **阴面（观测、运维与治理面 · 静）**：处理多机节点心跳（`cardo-probe`）、Tailscale 暴露面快照、全服务日志接管落盘（SQLite WAL / 轮转脱敏流）、Cloudflare 声明式对账、闲时补丁下载与验签。
- **阴阳交互契约**：
  - **阳 → 阴**：通过有界 `tokio::sync::mpsc` 通道异步投递脱敏流量脉冲；队列满时丢弃统计指标（记 `dropped_events` 计数），**绝不反压阻塞阳面真实请求**。
  - **阴 → 阳**：阴面完成 Schema 校验、冲突检测与自检后，一次性原子替换 `ArcSwap<RuntimeState>`，旧连接继续在旧快照上平稳结束，新请求零停机切至新快照。

### 1.3 三（三才 · Three Core Primitives）：消灭实体膨胀
`crates/cardo-core` 将庞杂的运维与网关对象全部收敛为 **3 个正交原语**：

| 原语 | 核心数据结构 | 统一覆盖的对象 | 我在解决什么问题？ |
| :--- | :--- | :--- | :--- |
| **`Endpoint`** | `id, kind, plane, address, transport, tls, auth_ref, health, labels` | Cloudflare 入口、Tailscale Serve、本机端口、远端 VPS 节点、业务站点、MCP 服务、模型上游 | 让“十几个网站/服务 + 多台设备 + AI 上游”用同一套坐标系管理与直达，消除碎片概念。 |
| **`Policy`** | `id, scope, allow_tools, deny_tools, strip_headers, inject_headers, max_response_bytes, rate_limit, model_aliases, redact_rules, read_only` | 虚拟 MCP 工具白名单、坏头清洗、写工具只读锁、逻辑模型映射、预算红线、脱敏规则 | 把过去散落多机本地配置与 Prompt 里的规则收口为单一可 Diff、可 Dry-Run、可回滚的机器强制契约。 |
| **`Stream`** | `ts, req_id, source, endpoint_id, kind, severity, status, err_class, ttft_ms, total_ms, bytes, redacted_summary` | 本机 systemd/文件日志、远端 `cardo-probe` 汇聚日志、Cardo 网关实时流量脉冲、审计事件 | 用同一条脱敏流管道同时支撑“全服务统一日志接管”与“AI 链路故障秒级归因”。 |

### 1.4 八（八卦 · 8 Orthogonal Capability Slots）：职责不交叉、单槽可热更新
八个正交能力槽两两对偶，均定义在 `cardo_core::traits`，模块间**禁止私下直接耦合**，统一经内核总线与三才原语协作：

| 卦象 | 能力槽 | 对偶关系 | 我在解决什么问题？ | 默认内建实现（Phase 1） | 市场化演进方向（Phase 2/3） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **乾** | `Identity` | 对偶 坤 | 终结多客户端碎片认证（Amp JWT、OAuth 2.1 PKCE/DCR/RFC 8707、Bearer、桌面 Session），后端零裸露。 | 封装移植 `memory-mcp-gateway` 全套 JWT / OAuth 2.1 / Bearer 鉴权引擎 | Clavis OIDC IdP、Passkey / WebAuthn、企业 SSO 模块 |
| **坤** | `VaultRef` | 对偶 乾 | 杜绝配置与日志泄露明文密钥；统一凭证按引用读取与全链路脱敏。 | `0600` 文件/Env 引用解析 + `cardo_core::redact` 全链路脱敏引擎 | Clavis 密钥保险箱引用、信封加密 KMS、自定义 DLP 规则包 |
| **震** | `Ingress` | 对偶 巽 | 无缝配合 Cloudflare 公网大枢纽（Tunnel / Access / DNS），消除手工多隧道撞端口与双轨切换风险。 | 声明式入口映射（`veritas.wiki` + `cardo.wiki` 双轨）、Cloudflare 状态只读对账与配置生成 | Cloudflare API 声明式自动编排模块、多边缘出口灾备模块 |
| **巽** | `Mesh` | 对偶 震 | 保留并善用 Tailscale（安全/直连/速度），汇聚多台机器的真实暴露面与节点健康。 | 重构原 `ops-console` 的 `tailscale serve --json` 暴露面真值 + `cardo-probe` 心跳/Steal%/磁盘采集 | 自动化网络诊断模块、跨机代理健康自检模块 |
| **坎** | `AiPipe` | 对偶 离 | 让所有 Agent 只连 Cardo 一个入口，根治工具面爆炸（101→精简包）、坏头故障（`exact-v1`）、超长输出与模型变动 404 雪崩。 | 虚拟 MCP 路由（`tools/list` 白名单过滤 + `tools/call` 写拦截）+ 请求头清洗/注入 + 有界截断 + 逻辑模型别名与硬预算预埋框架 | Phase 2 完整接管 `ai-api.cardo.wiki`（置于 Magpie 前，不动 Magpie 插件）、出口 PII 防火墙 |
| **离** | `Portal` | 对偶 坎 | 解决“每天打开十几个网站/项目/服务”的割裂感，让人只开一个枢纽站直达全部服务。 | 声明式服务目录 + 智能入口解析（优先内网/Tailnet 直连，按需走公网）+ 健康状态聚合 | 自定义 Workspace 视图模块、团队服务目录权限分组 |
| **艮** | `Ledger` | 对偶 兑 | 统一接管本机、远端节点、业务项目与网关自身全部日志，10 秒定位慢与错的真实根因。 | 重构原 `ops-console` 日志采集 + 远端 `cardo-probe` 脱敏日志推流接入 + 网关脉冲归因 + SQLite WAL 索引与诊断包导出 | Docker/K8s/Syslog/OTel 日志适配器模块、长周期冷归档 |
| **兑** | `ControlMcp` | 对偶 艮 | 对标 Cloudflare MCP，让 AI 安全接管运维与网络配置，同时支持模块市场与闲时热更新。 | Cardo MCP（`/cardo/mcp`）三档硬护栏：L1 只读诊断 → L2 `plan_config` Diff/Dry-Run → L3 `apply_plan` + `rollback` | 市场化模块签名安装、自动巡检与自愈策略包 |

---

## 2. 模块化双槽热更新与市场化极致安全机制

### 2.1 为什么拒绝进程内 `.so` 动态加载与不安全脚本？
- 进程内 `dlopen(.so)` 在 Rust 中无稳定 ABI 且单插件崩溃即令整个枢纽段错误退出；
- 无沙箱脚本插件可直接读进程内存与密钥文件，无法支撑市场化生态。

### 2.2 Cardo 双层热更新架构
1. **声明式配置与路由热更新（0ms 零中断）**：
   - 配置变更先通过 Schema + 端口/路由冲突 + 上游可达性 Dry-Run 校验；
   - 通过后写入带时间戳 `0600` 备份快照，经 `ArcSwap::store` 原子切换，**已建立的 SSE / Streamable HTTP 长连接在旧快照上自然完成，新请求即时生效**。
2. **模块级双槽热更新（Blue / Green Slot）**：
   - 每个能力槽维护 `active_slot` 与 `staging_slot` 及 `active_inflight: AtomicUsize`：
     1. **验签准入**：校验模块包 **SHA-256 + Ed25519 签名** + 显式 **Capability Manifest**（声明所需最小权限，未声明权限一律默认拒绝 Deny-All）；
     2. **预热自检**：在 `staging_slot` 启动新版本并执行健康探针与契约测试；
     3. **原子切流与排空**：自检通过后原子切换槽位指针，`old_slot` 等待 `active_inflight == 0`（带排空超时）后优雅卸载；
     4. **故障自动熔断回滚**：新槽运行期连续失败超阈值立即熔断并秒级切回旧槽，**绝不波及微内核与其他 7 个槽位**。
3. **市场化沙箱演进（Phase 1 落契约，Phase 2 接 WASM 运行时）**：
   - Phase 1 先在 `cardo-core` / `cardo-modules` 彻底固化 **Capability Manifest Schema、Ed25519 签名验证、双槽 `ModuleRegistry` 与沙箱进程/ABI 边界**（支持内置模块热切 + 受限子进程外部模块原型）；
   - Phase 2 在同一契约下无缝接入 **WASM Component Model (`wasmtime` / WASI)**，实现跨平台毫秒级冷启、几百 KB 内存占用与硬件级内存隔离的第三方模块市场。

---

## 3. 闲时零感增量自动更新（Idle-Aware Incremental Updater）

继承并升级原 `ops-console` v1.1.0 已验证的 `qbsdiff` (`bsdiff40`) 增量二进制更新引擎（并入 `reqwest socks` 特性支持代理环境）：

1. **只追踪正式稳定版**：仅接受 `draft=false && prerelease=false` 的规范 SemVer 发布；
2. **双校验防篡改**：先校验 `.delta` 与目标产物 **SHA-256**，再校验发布者 **Ed25519 签名**（签名不通过直接拒绝，不写盘）；
3. **离线预拼装（Staging）**：后台下载增量补丁（失配自动回退全量校验包），在临时受限目录完成补丁合成与离线 `--version` / 契约自检，**全程零影响当前服务**；
4. **闲时门禁（Idle Gate）——确认“无任务在跑”才切换**：
   - 仅当同时满足以下条件时触发原子切换：
     - `active_streams == 0`（无活跃 SSE / MCP 调用 / 模型代理流 / 日志实时流）；
     - 处于配置的闲时窗口（如 `03:00–05:00`）且连续静默超过 `min_idle_secs`（如 `120s`）；
     - 无正在进行的 `plan/apply` 配置事务；
   - 模块级热更新仅需满足**单模块** `module_inflight == 0`，无需等待整机闲时。
5. **原子替换 + `.bak` 自动回滚**：保留旧二进制 `.bak` 与旧配置快照；重启后若健康检查在 10 秒内未返回 `200 OK`，自动回滚 `.bak` 并拉回旧版本。

---

## 4. 极致安全、全链路加密与性能占用预算

### 4.1 纵深安全基线
| 安全层 | 硬性设计 | 解决什么问题？ |
| :--- | :--- | :--- |
| **私网传输** | 保留 **Tailscale WireGuard**（ChaCha20-Poly1305 端到端加密、NAT 直连） | 保证多设备互联安全、畅通与零代理损耗速度 |
| **公网边缘** | 协同 **Cloudflare TLS 1.3 + Zero Trust Tunnel / Access** | 解决无备案云主机公网安全封装与防扫防打 |
| **节点控制/日志推流** | `cardo-probe` 仅单向 push（无反向任意命令通道）+ **HMAC-SHA256 防重放签名（300s 窗口）** 或 mTLS | 边缘 512 MiB VPS 即使被攻破也无法反向控制总枢纽 |
| **本机边界** | 核心服务全部绑定 `127.0.0.1` / 指定 Tailnet IP，禁止裸听 `0.0.0.0`；未声明路径严格 404 Fail-Closed | 最小化暴露面 |
| **内存与执行安全** | `unsafe_code = "forbid"`、`unwrap_used = "deny"`、`clippy.toml` 禁止裸 `Command::new` | 从编译器层根除内存越界与 Shell 注入 |
| **脱敏与权限** | 数据目录 `0700`、密钥/状态/SQLite `0600`；全链路强制 `cardo_core::redact` | 零明文凭据落盘或混入日志/AI 上下文 |

### 4.2 高性能与低占用硬预算
| 指标 | 硬预算 | 保障手段 |
| :--- | :--- | :--- |
| **中心二进制 `cardo` 基础 RSS** | **`< 35 MiB`** | Rust `opt-level="z"`, `lto=true`, `rust-embed` 零 Node 运行时 |
| **边缘探针 `cardo-probe` RSS** | **`< 8 MiB`** | 单线程 Tokio runtime、无重依赖、指数退避防重连风暴 |
| **阳面路由转发附加延迟** | **`< 1 ms p99`**（本机回环） | `ArcSwap` 无锁查表 + 流式零拷贝转发 + `keepAlive: false` 防回环 502 |
| **前端静态资源体积** | 极简零外链 CDN | React 19 + 极简 CSS，无重型图表/动效库膨胀 |

---

## 5. 桌面端极简 4 页产品界面契约（初期不做手机端）

> 严格执行奥卡姆剃刀：将原 `ops-console` 的 5 个偏散视图与网关的 4 个构想视图**彻底压缩合并为 4 个桌面核心面**。不设冗余二级导航、不画无信息量装饰图表；每个页面、每个主元素必须直答「我在解决什么问题？」。

| 页面 | 我在解决什么问题？ | 页面仅保留的核心元素（每项有唯一使命） | 明确砍掉什么（绝不堆砌） |
| :--- | :--- | :--- | :--- |
| **1. `Hub`（总枢纽门户）** | 我每天要开十几个网站、项目与 AI 服务，如何在一个精致页面一眼看清状态并一键直达？ | ① 按分组排列的克制服务卡片（仅显示：名称、绿/黄/红状态灯、最优访问入口徽章、点击直达、异常角标）；<br>② 顶部一条**极薄异常横幅**（仅当某节点 Steal%/磁盘/隧道/服务告急时浮出，全绿时收起为单行静默胶囊）。 | 砍掉满屏仪表盘圆环、砍掉独立 Keepalive/Storage 顶栏页、砍掉静态装饰卡片套卡片。 |
| **2. `Network`（网络与节点中枢）** | Cloudflare、Tailscale、多台设备与本机端口之间到底怎么连、安不安全、通不通、性能如何？ | ① 左侧/上方：**节点互联条**（本机 + 远端 `cardo-probe` + Tailscale 直连/中继延迟；点击单节点才展开右侧详情抽屉看 CPU/Steal%/保活/磁盘 A-B-C）；<br>② 主体：**入口流向清单**（公网 Cloudflare Tunnel/域名 或 Tailscale Serve → 鉴权徽章 → 本机目标端口 + 实时探测状态）。 | 砍掉脱离实际决策的 3D/花哨地图、砍掉复刻 Cloudflare 全套 DNS 编辑表单。 |
| **3. `AI Connect`（Agent 大连接闸门）** | 如何让所有 Agent 只连一个枢纽，不爆工具面、不踩坏头、不被上游模型变更 404 打断？ | ① **虚拟 MCP 策略表**（Profile 名称、白名单工具数对比如 `101 → 12`、只读锁开关、坏头清洗规则、单次输出上限）；<br>② **模型北向契约表**（逻辑别名 → 上游真实目标、真实窗口声明、禁用/预算红线，Phase 2 接管实流量）；<br>③ **30 秒一键接入 + Cardo MCP 控制台**（按 Agent 一键复制脱敏接入片段，展示最近 `plan/apply` Diff 与一键回滚）。 | 砍掉 Magpie 账号池管理界面（严禁碰 Magpie 插件）、砍掉聊天窗口（交给 T3/Amp/Animus）。 |
| **4. `Logs`（全服务统一日志接管中心）** | 任意一台机器、任意一个项目或 AI 链路变慢/报错，如何在 10 秒内查清真实根因并交给 AI 排障？ | ① 极简三筛选栏（来源：全部 / 节点 / 服务 / 网关脉冲；级别：全部 / 仅异常；关键词搜索）；<br>② 高密度等宽 `tabular-nums` 统一脱敏日志流（网关脉冲行自带 `err_class`、`ttft_ms`、`resp_bytes` 彩色归因标签）；<br>③ 顶部单一动作：**「导出脱敏诊断快照」**（一键复制/下载结构化诊断包喂给任意 Agent）。 | 砍掉需要额外数据库集群的复杂 BI 报表；禁止任何未脱敏原始密钥展示。 |

---

## 6. 工作区 Crate 依赖图（严格无环）

```text
crates/cardo-core       (三才原语 · 八卦 Trait · 配置与校验 · redact · exec · Ed25519+bsdiff40+IdleGate 更新引擎)
  ├── crates/cardo-modules  (双槽 ModuleRegistry · Capability 沙箱守卫 · 八卦 8 槽默认内建模块)
  ├── crates/cardo-probe    (< 8 MiB 边缘探针 · 节点健康 + 远端服务日志脱敏推流 · socks5h 闲时自更新)
  └── crates/cardo-kernel   (极薄集中微内核 cardo 二进制 · 阴阳双面运行时 · ArcSwap · SQLite WAL · rust-embed)
web/                    (React 19 + TS + Vite 桌面极简 4 页 UI -> web/dist 内嵌至 cardo-kernel)
```
