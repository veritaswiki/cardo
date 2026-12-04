# Cardo Engineering Guardrails (`AGENTS.md`)

> 任何改动（代码、配置、页面元素、模块接口、文档）必须先回答：**「我在解决什么问题？」** 遵循第一性原理与奥卡姆剃刀（如无必要，勿增实体），严禁无意义的抽象膨胀与功能堆砌。

## 绝对红线（不可违背）

1. **零现网污染**：开发与测试全部限定在 `/home/ctyun/Workspaces/cardo` 内完成。**严禁修改、重启或干扰**宿主机运行中的 `ops-console.service`、`memory-mcp-gateway.service`、`magpie.service`、`nmem.service`、`openviking.service`、`cloudflared-*.service`、`ctyun-mihomo`，以及 `/home/ctyun/Workspaces/ops-console` 与 `/home/ctyun/memory-mcp-gateway`（两目录仅作只读参考）。
2. **严禁触碰 Magpie `agy` 插件**：绝不改动、切换、升级或重装任何 Magpie `agy` 相关插件及其配置。
3. **极致安全与零密钥入仓**：
   - Rust 工作区强制 `unsafe_code = "forbid"`、`unwrap_used = "deny"`、`dbg_macro = "deny"`、`todo = "deny"`；
   - 严禁 `std::process::Command::new` / `tokio::process::Command::new` 直调与任何 `sh -c` 拼接，所有外部命令必须经 `cardo_core::exec::run_cmd`（argv 数组 + 白名单 + 硬超时）；
   - 严禁将真实邮箱、个人真名、私有真实 IP、API Key、Token、Passphrase、Cookie 写入仓库代码、测试或文档；测试样例统一使用 RFC 2606 域名（`example.com` / `cardo.example`）与 `100.64.x.x` / `127.0.0.1`；
   - 运行时数据目录 `0700`、敏感状态与密钥引用文件 `0600`；全链路日志与错误返回必须经过 `cardo_core::redact`。
4. **严格边界**：安卓端严格限定为**方案二零 `VpnService` 本机回环（`127.0.0.1`）+ 三车道出站路由**架构（严禁申请 `BIND_VPN_SERVICE` 抢占手机代理 TUN）；不重造 Tailscale 传输层或代理内核；不复刻 Cloudflare 控制台；不在 Cardo 内建密码库或模型渠道抓取；`norma.wiki` 不得与本项目绑定。
5. **UI 克制与顶级工艺门禁**：桌面与移动端严格限制为 **4 个核心页面**（`Hub` / `Network` / `AI Connect` / `Logs`），遵循 [DESIGN.md](DESIGN.md) 六大设计宪法（零外部 CDN、零 `transition: all`、零 `!important`、零 `100vh`、零 `< 11px` 微字、Zero-Pill 元数据、WCAG AA ≥ 4.5:1、Emil Kowalski 物理动效、`@media (hover: hover)` 与移动端 11 项原生感），每个视图文件互不直接 import，锁死 `cardo-core` 契约类型并通过 `web/test/design-craft.test.ts` 与 `web/test/guardrails.test.ts`。

## 架构不变量（一二三八卦）

- 依赖图严格无环：`cardo-core` → `cardo-modules` / `cardo-probe` → `cardo-kernel`；`cardo-core` 禁止依赖 `axum` / `rusqlite` / UI。
- 阴阳双面隔离：阳面（数据/流量转发面）不得被阴面（SQLite 落盘、日志检索、探针采集、更新下载）阻塞；热重载必须使用原子指针切换（如 `arc-swap`）与优雅 drain。
- Cardo MCP 三档护栏不可跳过：只读查询 → `plan_config`（Schema + 冲突 + 连通性 Dry-Run Diff）→ `apply_plan`（`0600` 备份 + 原子热切 + 自检失败自动回滚）。
- 增量自更新必须带 **SHA-256 + Ed25519 签名校验 + 闲时门禁（活跃流 == 0）+ `.bak` 失败自动回滚**。

## 环境与代理说明（天翼云本机）

- 本机工具链：`rustc 1.100.0` / `cargo 1.100.0`（Rust edition 2024）、`node v22.22.0`、`npm 10.9.4`。
- 若 `cargo` 拉取 crates.io 或 `npm install` 访问外网超时，显式设置 `HTTPS_PROXY=http://127.0.0.1:7891 HTTP_PROXY=http://127.0.0.1:7891 NO_PROXY=127.0.0.1,localhost,::1`。
- 本地 Git 身份已锁定为脱敏身份，严禁覆盖为真实个人邮箱。

## 必过自动化门禁（Gate-First DoD）

合并或宣告完成前必须**实测全部 exit 0**（无报错不等于已验证）：

```bash
# 1. Rust 格式、静态安全与全量单测/契约测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. 前端类型检查、单测与生产构建（内嵌进 cardo 二进制）
cd web && npm run typecheck && npm test && npm run build && cd ..

# 3. 带嵌入式 UI 的 release 构建 + 端到端离线冒烟与零泄密扫描
cargo build --release --workspace
# 运行端到端验证脚本（验证 MCP 工具裁剪/写拦截、坏头清洗、Cardo MCP plan/apply/rollback、热切、闲时门禁、日志脱敏与 RSS 预算）
```
