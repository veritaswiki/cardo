# Cardo 全面实施计划与蜂群执行蓝图（`docs/PLAN.md`）

> 本计划将原 `ops-console`（Rust v1.1.0）与 `memory-mcp-gateway`（Node.js）合并重构为 **Cardo v0.1.0**。采用 **Gate-First（门禁前置）+ 严格独占写域** 设计，适配 `/swarm` 蜂群多专家并行施工、无碰撞合流与端到端实测闭环。

---

## 1. 只读参考资产清单（严禁修改源目录与现网服务！）

施工阶段可只读借鉴以下成熟逻辑，**绝不改动原文件或重启线上服务**：

1. **`/home/ctyun/Workspaces/ops-console`**（Rust v1.1.0，38/38 测试通过）：
   - `crates/ops-core/src/redact.rs` → 提炼升级为 `cardo_core::redact`（补充更多 Token/JWT/PII 模式）
   - `crates/ops-core/src/exec.rs` + `clippy.toml` → 提炼为 `cardo_core::exec`（零 Shell 注入）
   - `crates/ops-core/src/telemetry.rs` → 提炼为节点 `/proc/stat` steal%、`df`、`systemctl` 解析器
   - `crates/ops-core/src/update.rs`（含分支 `feat/reqwest-socks` 思路）→ 升级为带 **Ed25519 签名 + `socks5h` 代理 + Idle Gate 闲时门禁** 的 `cardo_core::update`
   - `crates/ops-server/src/store.rs` / `collectors/` → 重构为 Cardo 阴面 `Ledger` 与 `Mesh` 采集底座
   - `crates/ops-probe/src/main.rs` → 重构为 `cardo-probe`（新增远端服务日志脱敏采集 + HMAC-SHA256 防重放签名推流）
2. **`/home/ctyun/memory-mcp-gateway`**（Node.js 现网行为契约参考）：
   - `server.mjs` + `gemini-oauth.mjs` → 完整对齐协议行为（Amp JWT RS256/JWKS、OAuth 2.1 PKCE S256 + RFC 7591 DCR + RFC 8707 resource + RFC 9207 `iss` + RFC 9728/8414 `.well-known`、静态 Bearer、Streamable HTTP/SSE、`Mcp-Session-Id`、`loopback keepAlive: false`、双端 401 隔离），在 Rust 中去硬编码并升级为声明式配置。

---

## 2. 蜂群并行拆解与独占写域（Milestone 1 · v0.1.0 全栈可跑可测）

为了彻底防止多代理文件碰撞（Collisions），严格划分 **4 个独占施工写域 + 1 个独立验收与监控角色**，并采用 **两波 DAG（Wave 1 底座先立契约 → Wave 2 三路并行 → Wave 3 集成联调与终验）**：

### Wave 1：确立唯一真相源（阻塞后续全部编译，单人独占极速落地）
- **Worker `core-architect`（写域：`Cargo.toml`、`crates/cardo-core/**`、`cardo.example.yaml`）**
  - **目标**：搭建 Rust 2024 Workspace（含 `unsafe_code="forbid"`、`unwrap_used="deny"` 等 lints）并完整交付 `cardo-core`：
    1. **三才原语** (`src/model.rs`)：`Endpoint`、`Policy`、`StreamEvent`、`HubSnapshot`、`NodeStatus`、`LogEntry`、`ErrorClass`、`ApiEnvelope`；
    2. **声明式配置与校验** (`src/config.rs`)：`CardoConfig` YAML 加载、零明文凭据校验（仅 `env:` / `file:` 引用）、路由/端口冲突检测、配置 Diff 计算；
    3. **八卦 8 槽正交 Trait 与模块清单** (`src/module.rs`)：`ModuleManifest`（id/version/slot/sha256/ed25519_sig/capabilities）、`Capability` 枚举（默认 Deny-All）、8 槽 Trait 签名、`SlotHealth`；
    4. **安全底座**：`src/redact.rs`（密钥/JWT/Bearer/邮箱/手机号脱敏）、`src/exec.rs`（argv 白名单 + 超时 + 零 Shell 注入）、`src/telemetry.rs`（Linux `/proc`、`df`、`systemctl` 解析）；
    5. **闲时增量更新引擎** (`src/update.rs`)：`qbsdiff` (`bsdiff40`) 补丁合成 + SHA-256 + **Ed25519 验签** + `reqwest` (`rustls-tls` + `socks`) + **IdleGate 状态机**（`active_streams == 0` + 闲时时间窗 + 静默时长门禁 + `.bak` 自动回滚逻辑）；
    6. **契约单测**：`crates/cardo-core/tests/architecture_contracts.rs` + 全模块单测，确保 `cargo test -p cardo-core` 全绿。
  - **交接门禁**：`cardo-core` 编译与单测 100% 通过后，向协调者回报解锁 Wave 2。

### Wave 2：三路完全正交并行施工（零文件交叉）

- **Worker `modules-engineer`（写域：`crates/cardo-modules/**`）**
  - **目标**：实现双槽热更新注册表 + 市场化验签/权限沙箱守卫 + 八卦 8 槽内建核心模块：
    1. **热更新与沙箱守卫** (`src/registry.rs`, `src/sandbox.rs`)：`ModuleRegistry` 双槽（Active/Staging）原子切换、inflight 计数排空、失败熔断自动回滚旧槽；市场模块 Ed25519 签名验证与 Capability 白名单拦截器；
    2. **`Identity`（乾）** (`src/identity.rs`)：统一认证管线——静态 Bearer（常量时间比对）、Amp Workload-Identity JWT（RS256 + JWKS 缓存 + 代理支持）、OAuth 2.1 完整闭环（`.well-known` RFC 8414/9728 + DCR + PKCE S256 + 个人授权 + `refresh_token` 轮换 + RFC 8707 资源受众隔离）与桌面管理会话 Token；
    3. **`VaultRef`（坤）** (`src/vault_ref.rs`)：`0600` 凭据文件/环境变量安全加载与 mtime 缓存（永不在错误中泄漏文件名或值）+ 出口脱敏适配器；
    4. **`Ingress`（震）& `Mesh`（巽）** (`src/ingress.rs`, `src/mesh.rs`)：声明式公私网入口解析（支持 `veritas.wiki` + `cardo.wiki` 双轨、Cloudflare 配置摘要与健康对账）、`tailscale serve status --json` 暴露面真值解析、节点状态聚合；
    5. **`AiPipe`（坎）** (`src/ai_pipe.rs`)：
       - **虚拟 MCP 工具集策略引擎**：拦截 JSON-RPC `tools/list` 按 Profile 白名单裁剪（如只读包/精简包）、拦截 `tools/call` 物理拒绝未授权或写删工具（返回明确 `policy_blocked`）；
       - **客户端协议与坏头清洗**：按路由剥离黑名单请求头（默认自动剥离 `x-nmem-space-protocol` 故障头），自动按 Profile 注入上游兼容头（如 `X-Nowledge-Tool-Schema-Profile: google_genai`）；
       - **有界输出保护**：超长非流式响应截断并带结构化截断说明；
       - **逻辑模型别名与硬预算契约**：解析逻辑模型名 → 上游真实模型 + 准确 `context_window`、强制拦截禁用模型/档位黑名单与频控预算（为 Phase 2 接管 Magpie 北向做好即插即用引擎）；
    6. **`Portal`（离）& `Ledger`（艮）** (`src/portal.rs`, `src/ledger.rs`)：统一服务目录最优入口计算；统一日志接管管道（本机 systemd 白名单 + 文件尾读 + 远端 probe 日志接收校验 + 网关流量脉冲归因 + 全量 `redact` 脱敏）；
    7. **`ControlMcp`（兑）** (`src/control_mcp.rs`)：实现标准 Streamable HTTP MCP 服务端 `/cardo/mcp`，严格落地三档护栏：
       - L1 只读：`cardo_status`、`cardo_routes_list`、`cardo_logs_query`、`cardo_diagnose_pulse`、`cardo_generate_client_config`、`cardo_modules_list`；
       - L2 预览：`cardo_plan_config`（生成 `plan_id` + 完整结构化 Diff + Schema/冲突校验报告，零副作用）；
       - L3 受控生效：`cardo_apply_plan(plan_id)`（强制校验 `plan_id` 对应哈希 → 写 `0600` 备份 → 原子热切 → 冒烟失败自动回滚）与 `cardo_rollback`。
  - **门禁**：每个模块均有完备单测，`cargo test -p cardo-modules` 100% 通过。

- **Worker `kernel-probe-engineer`（写域：`crates/cardo-kernel/**`、`crates/cardo-probe/**`、`deploy/**`）**
  - **目标**：打造极薄集中微内核 `cardo` 单二进制与 `< 8 MiB` 边缘探针 `cardo-probe`：
    1. **`cardo-kernel`（阴阳双面分离）**：
       - **阳面（Data Plane）**：`axum` + `reqwest`/`hyper` 流式代理（禁用回环长连接复用防 ECONNRESET 502、支持 SSE/Streamable HTTP、`active_streams` 精确原子计数）、`ArcSwap<RuntimeState>` 零锁热切、路由表覆盖：AI MCP 路由（含虚拟 Profile 端点）、OAuth 2.1 端点、逻辑模型北向路由、`/cardo/mcp`、`/healthz`（分层健康）与管理 API `/api/*`；
       - **阴面（Control & Ops Plane）**：SQLite WAL（`0600` 权限，存节点心跳、7 天指标、统一脱敏日志索引、配置版本快照）、有界异步脉冲通道（绝不反压阳面）、定时节点/Tailscale/服务采集器、闲时增量更新守护与 `rust-embed` 内嵌桌面 UI；
       - **CLI 子命令**：`cardo --config <path>`、`cardo --snapshot-once`、`cardo validate`、`cardo self-update [--check|--apply|--rollback]`、`cardo module verify`、`cardo pack-release`。
    2. **`cardo-probe`（边缘极轻探针）**：
       - 单线程 Tokio runtime，常驻 `< 8 MiB RSS`；
       - 指数退避心跳（节点 CPU/Steal%/内存/磁盘/服务状态）+ **新增白名单服务日志增量脱敏采集与 HMAC-SHA256 签名推流至中心枢纽**；
       - 支持 `socks5h` 代理的正式版闲时增量自更新（`self-update`）。
    3. **部署模板 (`deploy/`)**：脱敏 systemd unit（`cardo.service`、`cardo-probe.service`、闲时更新 timer）与运行说明（绝不触碰宿主机现有 unit）。
  - **门禁**：`cargo test -p cardo-kernel -p cardo-probe` 全绿，含完整端到端 HTTP/MCP/日志/热切/闲时更新集成测试。

- **Worker `ui-craftsman`（写域：`web/**`）**
  - **目标**：严格按第一性原理与奥卡姆剃刀打造**极度精美、极度克制的桌面端 4 页 UI**（初期不做移动端适配、零外链 CDN、零重型依赖、React 19 + TS + Vite）：
    1. 视觉与排版规范：克制极简工业美学（高对比中性色阶 + 单一清晰语义色、严格 `tabular-nums`、精致微动效且零 `transition: all`、`prefers-reduced-motion` 完整支持、禁止卡片套卡片与无意义渐变/废话）；
    2. 4 个独立互不 import 的核心视图（文件顶部注释写明「本页解决什么问题」）：
       - `web/src/views/HubView.tsx`：总枢纽服务门户（一键直达所有已接入项目/网站/服务 + 异常驱动静默顶栏）；
       - `web/src/views/NetworkView.tsx`：网络与节点中枢（Cloudflare 入口 + Tailscale 暴露面真值 + 节点健康条与按需展开的详情抽屉）；
       - `web/src/views/AiConnectView.tsx`：Agent 大连接闸门（虚拟 MCP 裁剪策略表、逻辑模型契约表、30 秒一键接入配置生成器、Cardo MCP 变更 Diff 与一键回滚）；
       - `web/src/views/LogsView.tsx`：全服务统一日志接管中心（多源筛选 + 实时脱敏等宽日志流 + 网关脉冲归因标签 + 一键导出脱敏诊断包）；
    3. 类型契约严格锁定 `cardo-core` wire schema，补齐 `web/test/*.test.ts` 单测，产出 `web/dist` 供 `rust-embed` 打包。
  - **门禁**：`npm run typecheck && npm test && npm run build` 全部 exit 0，零 `transition: all`、零外部 URL/CDN、零 PII。

### Wave 3：全链路合流与独立 Gate-First 终验
- **Worker `qa-verifier`（写域：`scripts/verify-e2e.mjs` 或 Rust 集成验证测试，读全仓）+ `monitor`（防停滞监控）**
  - 跑完并留存全部可复现实测证据：
    1. `cargo fmt --all -- --check` → exit 0
    2. `cargo clippy --workspace --all-targets -- -D warnings` → exit 0（验证零 `unsafe`、零 `unwrap`、零裸 `Command::new`）
    3. `cargo test --workspace` → 全部通过
    4. `cd web && npm run typecheck && npm test && npm run build` → 全部通过
    5. `cargo build --release --workspace` → 实测 `cardo` 与 `cardo-probe` 二进制大小与离线启动 RSS（验证中心 `< 35 MiB`、探针 `< 8 MiB`）
    6. **真实进程离线 E2E 冒烟闭环**（起本地 mock 上游 + 真实 `cardo` 进程绑定临时回环端口，零触碰现网）：
       - 虚拟 MCP `tools/list` 白名单裁剪通过 + 未授权写工具 `tools/call` 被网关直接拦截返回 `policy_blocked`；
       - 带 `x-nmem-space-protocol: exact-v1` 请求经清洗后上游实收零该头并返回 200；
       - OAuth 2.1（`.well-known` + DCR + PKCE S256 + refresh 轮换 + RFC 8707 隔离）与 Amp JWT / Bearer 双向 401 隔离全通过；
       - `cardo-probe` 签名心跳 + 远端脱敏日志推流进入中心 `Logs` API 实时可查；
       - Cardo MCP `/cardo/mcp` 走通 `cardo_status` → `cardo_plan_config`（非法配置拦截 + 合法 Diff）→ `cardo_apply_plan` 热切生效 → `cardo_rollback` 还原；
       - 模块双槽热切 + Ed25519 验签拒绝篡改包 + IdleGate 门禁（活跃流 > 0 时延迟更新、流归零后放行）实测通过；
       - 全仓文件 + 运行时日志正则扫描：**0 处真实邮箱、个人真名、密钥明文或非法外链**；
       - 桌面端 UI 实测检查（如浏览器/预览可用则抓图目视核验，无报错、零横向溢出、零外链请求）。

---

## 3. 长期路线图（Milestone 1 之后）

- **Milestone 2（双轨灰度接管现网）**：在不中断现有服务前提下，以双轨方式灰度接管天翼云 `ops-console`（`:4320`）、`memory-mcp-gateway`（`:18080`）与 `ai-api.cardo.wiki`（置于 Magpie 前提供逻辑模型契约与硬预算护栏，严格不动 Magpie 插件），并在远端 VPS 换装 `cardo-probe`。
- **Milestone 3（WASM 市场化生态与团队化）**：接入 `wasmtime` WASM Component 沙箱运行第三方签名模块；对接 `clavis.wiki` OIDC IdP 与高危操作 WebAuthn 人工审批；推出开源核心 + 模块市场商业形态。
