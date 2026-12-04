# Cardo Design System & Craft Constitution (`DESIGN.md`)

> **What / Why / How**
> - **What**: The authoritative UI/UX design system and enforceable craft contract for Cardo's embedded 4-page console (`Hub` / `Network` / `AI Connect` / `Logs`) across desktop browsers and Android Plan-2 WebView.
> - **Why**: A unified network, service ledger, and AI gateway hub surfaces dense operational truth. Without strict aesthetic discipline, dashboards decay into badge soup, noisy nested boxes, illegible micro-text, sticky mobile hovers, and layout blowouts under extreme strings.
> - **How**: Codify six Braun/Swiss + Linear/Vercel-inspired craft laws into CSS design tokens ([tokens.css](file:///home/ctyun/Workspaces/cardo/web/src/styles/tokens.css)), stylesheets ([app.css](file:///home/ctyun/Workspaces/cardo/web/src/styles/app.css)), static AST/CSS assertions ([design-craft.test.ts](file:///home/ctyun/Workspaces/cardo/web/test/design-craft.test.ts) & [guardrails.test.ts](file:///home/ctyun/Workspaces/cardo/web/test/guardrails.test.ts)), and real-Chrome 2× DPR dual-theme visual verification (including `break-ui` stress fixtures).

---

## 1. First Principles, Occam's Razor & Cognitive Minimalism

- **Every pixel justifies its existence**: Every section, metric, and control answers *"What user decision does this unblock?"*
- **Strictly 4 top-level pages**: `Hub`, `Network`, `AI Connect`, `Logs`. No secondary sub-nav sprawl, no decorative KPI rings, no card-inside-card sandwiches.
- **Asymmetric visual hierarchy**: Rely on whitespace, `1px` hairline dividers, and gentle surface stepping rather than uniform boxed card grids.
- **Hide raw plumbing until requested**: High-signal status stays scannable at a glance; raw YAML diffs, service unit telemetry, and full redacted log payloads open on demand in focused slide drawers.

## 2. 90/10 Neutral Order, Zero-Pill Metadata & Optical Elevation

- **90/10 Chromatic Balance**: ≥ 90% calm high-contrast neutral surfaces (`Obsidian Precision` deep slate in Dark; `Warm Ceramic` stone paper in Light—never sterile flat cold gray). Reserve the single primary accent exclusively for primary actions, active focus, and active navigation state. Semantic status colors (ok / warn / critical) pair with explicit text or `6–7px` status dots—never raw emoji or neon gradients.
- **Zero-Pill Metadata**: Never wrap static metadata (app version, node role, protocol, track, host/source identifiers, stream counters) in bordered capsule pills. Use quiet `·`-separated typography, `tabular-nums`, and subtle semantic dots. Restrict bordered pills strictly to compact high-signal policy/HTTP status markers (`Read-Only`, `403`, `policy_blocked`, `-33%`, effort caps, plan states).
- **WCAG AA ≥ 4.5:1 Hard Floor**: Every text token (`--ink-primary`, `--ink-secondary`, `--ink-muted`) MUST achieve ≥ 4.5:1 contrast ratio against `--bg-canvas`, `--bg-surface`, and `--bg-elevated` in both Dark and Light themes (mechanically verified in `design-craft.test.ts`).
- **Dual-Layer Optical Shadows & Concentric Radii**: Every elevated surface pairs a tight contact shadow with a soft ambient shadow and subtle `1px` specular hairline (`rgba(255,255,255,0.08)` dark / `rgba(20,18,15,0.08)` light). Nested corners obey concentric geometry (`--radius-lg: 14px` → `--radius-md: 10px` → `--radius-sm: 6px` → `--radius-xs: 4px`).

## 3. Precision Typography & Optical Alignment

- **Zero external font CDNs**: Maximum two system-native families (`--font-sans` + `--font-mono`).
- **No unreadable micro-text**: Zero `font-size < 11px` anywhere in CSS. Primary text `13–14px`; compact telemetry/table headers `11.5–12px`.
- **Sentence Case over All-Caps**: Zero `text-transform: uppercase`. Headings, table columns, and section headers use clean Sentence Case with tight negative tracking (`-0.015em` to `-0.025em`) and `text-wrap: balance`.
- **Prose & Numeric Hygiene**: Descriptive copy uses `text-wrap: pretty`. All numbers, latencies, bytes, SHAs, ports, and timestamps enforce `font-variant-numeric: tabular-nums slashed-zero`.
- **Zero layout jump**: Hover, active, and selected states NEVER mutate `font-weight`. Root scrollbars reserve space via `scrollbar-gutter: stable`.

## 4. Emil Kowalski Physical Motion & Frequency Gating

- **0ms high-frequency actions**: View switching (`1/2/3/4`), filter toggles, list selection, and command-palette keyboard navigation respond instantaneously with zero artificial delay.
- **Decelerating low-frequency overlays**: Drawers and the Command Palette enter over `150–200ms` using `cubic-bezier(0.23, 1, 0.32, 1)`. Modals enter from `scale(0.96)` + `opacity: 0` (never `scale(0)`).
- **Tactile press damping**: Interactive buttons respond to active press with `transform: scale(0.97)`.
- **GPU-only & reduced-motion clean**: Animate strictly `transform` and `opacity` (including `scaleX` progress bars). Zero `transition: all`. `prefers-reduced-motion: reduce` disables motion cleanly without `!important`.

## 5. Invisible Interaction Craft & 11-Point Mobile Native Ergonomics

- **Zero dead zones**: Navigation tabs, list rows, and palette options fill spacing with internal padding; controls apply `user-select: none`; decorative chrome applies `pointer-events: none`.
- **Touch-native mobile baseline (`<= 768px`)**:
  1. Use `100dvh` everywhere—zero `100vh`.
  2. Mobile `<input>`, `<select>`, and `<textarea>` set `font-size: 16px` to prevent WebView/iOS auto-zoom.
  3. Apply `touch-action: manipulation` and `-webkit-tap-highlight-color: transparent` to interactive elements.
  4. Wrap all `:hover` visual transitions in `@media (hover: hover) and (pointer: fine)` to eliminate sticky touch hover.
  5. Enforce `>= 44×44px` touch targets on all mobile interactive controls.
  6. Respect `env(safe-area-inset-*)` on top header, fixed bottom 4-tab nav, main bottom clearance, and full-width drawers.
  7. Transform wide desktop tables into zero-clip labeled stacked cards (`data-label`) on narrow screens.

## 6. Resilience Under Extreme Data (`break-ui`), Skeletons & Zero CSS Pollution

- **Zero `!important`** anywhere in `web/src/**/*.css`.
- **Semantic z-index scale**: All layering flows strictly from `--z-header`, `--z-nav`, `--z-scrim`, `--z-drawer`, `--z-modal`, `--z-popover`, and `--z-toast` (zero magic z-index numbers).
- **Geometric Skeletons & Actionable Empty States**: Cold-load placeholders render geometry-matched skeletons (`ViewSkeleton`) instead of plain loading strings; empty states clearly communicate cause and action.
- **`break-ui` Hardening**: All flex/grid children declare `min-width: 0` with graceful ellipsis or `overflow-wrap: anywhere`, verified in real headless Chrome against 100–200 character unbroken hostnames/node IDs/URLs/messages and `9,999,999`-scale counters with `scrollWidth <= innerWidth`.

## 7. Multi-Tenant Auth Gate, Workspace Switcher, Account Drawer & Code-Split Budget

- **4-Page Shell Invariant**: Multi-tenant accounts, RBAC, scoped API tokens, workspace-isolated resources, and active sessions MUST NOT add a fifth navigation tab. They live exclusively inside three focused surfaces: `AuthGate` (unauthenticated/bootstrap), `WorkspaceSwitcher` (top-bar popover), and `AccountDrawer` (wide slide-over drawer).
- **Auth Gate (`data-cardo-entity="auth-gate"`)**: Centered `max-width: 400px` surface on `100dvh` `--bg-canvas` with the Cardo compass mark, Sentence Case headings (`Set up your Cardo workspace` / `Sign in to Cardo` / `Create your account`), and segmented mode tabs obeying `setup_required` and `registration_mode`. Configured Google, GitHub, and OIDC SSO links render crisp inline `currentColor` SVG marks (zero external assets, zero hardcoded colors, zero unconfigured dead buttons, zero email literals in placeholders or source).
- **Workspace Switcher (`data-cardo-entity="workspace-switcher"`)**: Ultra-compact header trigger (`30px` desktop / `44px` mobile, `min-width: 0` truncation) plus a `no-referrer` avatar/initials button opening `AccountDrawer`. The `--z-popover` menu lists workspaces with Zero-Pill `personal/team · role` metadata alongside `+ New workspace` and `Account & settings`.
- **Account Drawer (`data-cardo-entity="account-drawer"`)**: Built on `drawer-panel drawer-panel-wide` (Esc, scrim guard, Tab focus trap, full-width mobile) with 4 segmented sections (`Workspaces`, `Members`, `API Tokens`, `Resources`). Enforces RBAC visibility, 2-step inline confirmations on destructive member/token revocations, one-time copyable `.secret-callout` reveals for invite codes and `cardo_pat_*` tokens, instant client-side JSON validation for `WorkspaceResourcesDoc`, and active-session revocation.
- **Code-Split Bundle Budget**: Runtime dependencies remain strictly locked to `preact`. Lazy-load `AuthGate`, `AccountDrawer`, and `AiConnectView` via dynamic `import()` (with hover/focus chunk+data prefetch) so initial cold-wire load preserves Cardo's tight budget (`< 80 kB` raw / `< 28 kB` gzip-9 entry `index-*.js`; `< 130 kB` raw / `< 38 kB` gzip-9 initial cold load `index.html + index-*.css + index-*.js`; `< 165 kB` raw / `< 50 kB` gzip-9 total `web/dist` across all lazy chunks + CSS) with compile-time gzip-9, `ETag`/`304`, and immutable `/assets/*` caching.
