---
name: Cardo Design System
description: Three-theme visual and micro-interaction contract for cardo.wiki fusing VeritasWiki Design System v2.0 (Crisp White Desk, Warm Paper, Carbon Noir) with Cardo's Heptabase Research Blue single-accent operational workbench across Hub, Network, AI Connect, and Logs.
colors:
  white-shell: "#FAFAF8"
  white-canvas: "#F7F7F7"
  white-board: "#EEEDED"
  white-sheet: "#FFFFFF"
  white-input: "#FCFCFC"
  white-muted-bg: "#EBEBEB"
  white-border: "#E6E6E4"
  white-border-strong: "#D4D4D0"
  white-ink-primary: "#141414"
  white-ink-reading: "#2E2E2E"
  white-ink-secondary: "#595959"
  white-ink-muted: "#666560"
  paper-canvas: "#F7F5F0"
  paper-surface: "#EFECE4"
  paper-sheet: "#FCFBF8"
  paper-border: "#DFDBD1"
  paper-border-strong: "#C5BFB3"
  paper-ink-primary: "#1F1E1C"
  paper-ink-secondary: "#524F49"
  paper-ink-muted: "#66625B"
  carbon-canvas: "#0B0D0C"
  carbon-board: "#141615"
  carbon-surface: "#121614"
  carbon-sheet: "#191F1C"
  kuro-forest: "#182A1F"
  carbon-border: "#262D29"
  carbon-border-strong: "#39433D"
  parchment-ink: "#ECEAE0"
  parchment-secondary: "#B4B6AA"
  parchment-muted: "#8E9288"
  amp-ink-hover: "#292929"
  research-blue-light: "#1967D2"
  research-blue-dark: "#5EA0FF"
  kuro-pine-light: "#166534"
  kuro-pine-dark: "#34D399"
  status-warn-light: "#8F5810"
  status-warn-dark: "#FBBF24"
  status-danger-light: "#B42318"
  status-danger-dark: "#F87171"
typography:
  display:
    fontFamily: "Instrument Sans, IBM Plex Sans, -apple-system, BlinkMacSystemFont, PingFang SC, Noto Sans SC, sans-serif"
    fontSize: "2.25rem"
    fontWeight: 500
    lineHeight: 1.12
    letterSpacing: "-0.03em"
  headline:
    fontFamily: "IBM Plex Sans, Inter, -apple-system, BlinkMacSystemFont, PingFang SC, Noto Sans SC, sans-serif"
    fontSize: "1.375rem"
    fontWeight: 600
    lineHeight: 1.28
    letterSpacing: "-0.02em"
  title:
    fontFamily: "IBM Plex Sans, Inter, -apple-system, BlinkMacSystemFont, PingFang SC, Noto Sans SC, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 600
    lineHeight: 1.38
    letterSpacing: "-0.015em"
  body:
    fontFamily: "Inter, IBM Plex Sans, -apple-system, BlinkMacSystemFont, PingFang SC, Noto Sans SC, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
  label:
    fontFamily: "Inter, IBM Plex Sans, -apple-system, BlinkMacSystemFont, PingFang SC, Noto Sans SC, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0em"
  mono:
    fontFamily: "Berkeley Mono, JetBrains Mono, SF Mono, ui-monospace, Menlo, Consolas, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
rounded:
  xs: "4px"
  sm: "6px"
  md: "10px"
  lg: "14px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
  xxl: "48px"
components:
  button-ink-white:
    backgroundColor: "{colors.white-ink-primary}"
    textColor: "{colors.white-sheet}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  button-ink-white-hover:
    backgroundColor: "{colors.amp-ink-hover}"
    textColor: "{colors.white-sheet}"
  button-accent-white:
    backgroundColor: "{colors.research-blue-light}"
    textColor: "{colors.white-sheet}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  button-accent-dark:
    backgroundColor: "{colors.research-blue-dark}"
    textColor: "{colors.carbon-canvas}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  button-secondary-white:
    backgroundColor: "{colors.white-sheet}"
    textColor: "{colors.white-ink-reading}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "36px"
  button-secondary-dark:
    backgroundColor: "{colors.carbon-sheet}"
    textColor: "{colors.parchment-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "36px"
  card-white:
    backgroundColor: "{colors.white-sheet}"
    textColor: "{colors.white-ink-reading}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  card-paper:
    backgroundColor: "{colors.paper-sheet}"
    textColor: "{colors.paper-ink-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  card-dark:
    backgroundColor: "{colors.carbon-sheet}"
    textColor: "{colors.parchment-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  input-white:
    backgroundColor: "{colors.white-input}"
    textColor: "{colors.white-ink-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "8px 12px"
    height: "38px"
  input-dark:
    backgroundColor: "{colors.carbon-surface}"
    textColor: "{colors.parchment-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "8px 12px"
    height: "38px"
  topbar-white:
    backgroundColor: "{colors.white-canvas}"
    textColor: "{colors.white-ink-reading}"
    typography: "{typography.label}"
    padding: "0 16px"
    height: "44px"
  topbar-dark:
    backgroundColor: "{colors.carbon-surface}"
    textColor: "{colors.parchment-ink}"
    typography: "{typography.label}"
    padding: "0 16px"
    height: "44px"
---

# Design System: Cardo Design System (`cardo.wiki`)

## Overview

**Creative North Star: "Pure Drafting Paper × Precision Ink Operational Workbench"**

- **What**: Authoritative UI/UX design system and enforceable craft contract for Cardo's embedded 4-page console (`Hub`, `Network`, `AI Connect`, `Logs`) across desktop browsers and Android Plan-2 WebView, aligned with VeritasWiki Design System v2.0 (`.impeccable/design.json`) and enforced by `web/src/styles/tokens.css`, `web/src/styles/app.css`, `web/test/design-craft.test.ts`, and `web/test/guardrails.test.ts`.
- **Why**: A unified network, service ledger, and AI gateway hub surfaces dense operational truth. Without strict aesthetic discipline, dashboards decay into badge soup, noisy nested boxes, illegible micro-text, sticky mobile hovers, and layout blowouts under extreme strings.
- **First Principles**: Every pixel, section, metric, and control answers *"What user decision does this unblock?"* Keep strictly **4 top-level pages** (`Hub`, `Network`, `AI Connect`, `Logs`) with no fifth navigation tab, no decorative KPI rings, and no card-inside-card sandwiches. Hide raw plumbing (YAML diffs, systemd unit telemetry, redacted log payloads) until requested in focused slide drawers.

## Colors

- **Three-Theme Surface Architecture (90/10 Neutral Order)**:
  - **Crisp White Desk**: `{colors.white-shell}` outer shell, `{colors.white-canvas}` canvas, `{colors.white-sheet}` elevated sheet, `{colors.white-border}` hairlines, `{colors.white-ink-primary}` / `{colors.white-ink-secondary}` / `{colors.white-ink-muted}` inks.
  - **Warm Ceramic / Paper**: `{colors.paper-canvas}` canvas, `{colors.paper-surface}` secondary surface, `{colors.paper-sheet}` sheet, `{colors.paper-border}` borders, `{colors.paper-ink-primary}` / `{colors.paper-ink-secondary}` / `{colors.paper-ink-muted}` inks.
  - **Carbon Noir / Obsidian Precision**: `{colors.carbon-canvas}` canvas, `{colors.carbon-surface}` primary surface, `{colors.carbon-sheet}` elevated sheet, `{colors.kuro-forest}` active dark tint, `{colors.carbon-border}` borders, `{colors.parchment-ink}` / `{colors.parchment-secondary}` / `{colors.parchment-muted}` inks.
- **Single-Product Accent (`cardo.wiki`)**: Heptabase Research Blue — `{colors.research-blue-light}` in Light/Paper themes and `{colors.research-blue-dark}` in Dark theme — reserved exclusively for primary actions (`{components.button-accent-white}` / `{components.button-accent-dark}`), active focus rings, and active navigation state.
- **Semantic Status Tokens**: OK `{colors.kuro-pine-light}` / `{colors.kuro-pine-dark}`, Warn `{colors.status-warn-light}` / `{colors.status-warn-dark}`, Critical/Danger `{colors.status-danger-light}` / `{colors.status-danger-dark}`. Always pair with explicit text or `6–7px` status dots—never raw emoji or neon gradients.
- **WCAG AA ≥ 4.5:1 Hard Floor**: Every text token (`--ink-primary`, `--ink-secondary`, `--ink-muted`) MUST achieve ≥ 4.5:1 contrast ratio against `--bg-canvas`, `--bg-surface`, and `--bg-elevated` in both Dark and Light themes (mechanically verified in `web/test/design-craft.test.ts`).

## Typography

- **Zero External Font CDNs**: Maximum two system-native families (`{typography.body}` sans + `{typography.mono}` monospace).
- **Scale & Readability Floor**: Zero `font-size < 11px` anywhere in CSS. Display `{typography.display}`, headline `{typography.headline}`, title `{typography.title}`, primary body `{typography.body}` (`13–14px`), compact telemetry/table labels `{typography.label}` (`11.5–13px`), and monospace `{typography.mono}`.
- **Sentence Case over All-Caps**: Zero `text-transform: uppercase`. Headings, table columns, and section headers use clean Sentence Case with tight negative tracking (`-0.015em` to `-0.025em`) and `text-wrap: balance`.
- **Prose & Numeric Hygiene**: Descriptive copy uses `text-wrap: pretty`. All numbers, latencies, bytes, SHAs, ports, and timestamps enforce `font-variant-numeric: tabular-nums slashed-zero`.
- **Zero Layout Jump**: Hover, active, and selected states NEVER mutate `font-weight`. Root scrollbars reserve space via `scrollbar-gutter: stable`.

## Layout

- **Asymmetric Visual Hierarchy & Spacing Scale**: Rely on whitespace (`{spacing.xs}` through `{spacing.xxl}`), `1px` hairline dividers, and gentle surface stepping rather than uniform boxed card grids.
- **4-Page Shell Invariant**: Top bar (`{components.topbar-white}` / `{components.topbar-dark}`) navigates strictly between `Hub`, `Network`, `AI Connect`, and `Logs` (`1`/`2`/`3`/`4` hotkeys). Multi-tenant accounts, RBAC, scoped API tokens, workspace-isolated resources, and active sessions MUST NOT add a fifth navigation tab.
- **Mobile & Android Plan-2 WebView Baseline (`<= 768px`)**:
  1. Use `100dvh` everywhere—zero `100vh`.
  2. Mobile `<input>`, `<select>`, and `<textarea>` set `font-size: 16px` to prevent WebView/iOS auto-zoom.
  3. Apply `touch-action: manipulation` and `-webkit-tap-highlight-color: transparent` to interactive elements.
  4. Wrap all `:hover` visual transitions in `@media (hover: hover) and (pointer: fine)` to eliminate sticky touch hover.
  5. Enforce `>= 44×44px` touch targets on all mobile interactive controls.
  6. Respect `env(safe-area-inset-*)` on top header, fixed bottom 4-tab nav, main bottom clearance, and full-width drawers.
  7. Transform wide desktop tables into zero-clip labeled stacked cards (`data-label`) on narrow screens.
- **`break-ui` Resilience**: All flex/grid children declare `min-width: 0` with graceful ellipsis or `overflow-wrap: anywhere`, verified against 100–200 character unbroken hostnames/node IDs/URLs/messages and `9,999,999`-scale counters with `scrollWidth <= innerWidth`.

## Elevation & Depth

- **Dual-Layer Optical Shadows**: Every elevated surface (`{components.card-white}`, `{components.card-paper}`, `{components.card-dark}`) pairs a tight contact shadow with a soft ambient shadow and subtle `1px` specular hairline (`rgba(255,255,255,0.08)` dark / `rgba(20,18,15,0.08)` light).
- **Semantic z-index Scale**: All layering flows strictly from `--z-header`, `--z-nav`, `--z-scrim`, `--z-drawer`, `--z-modal`, `--z-popover`, and `--z-toast` (zero magic z-index numbers).
- **Emil Kowalski Physical Motion & Frequency Gating**:
  - **0ms high-frequency actions**: View switching (`1/2/3/4`), filter toggles, list selection, and command-palette keyboard navigation respond instantaneously with zero artificial delay.
  - **Decelerating low-frequency overlays**: Drawers and the Command Palette enter over `150–200ms` using `cubic-bezier(0.23, 1, 0.32, 1)`. Modals enter from `scale(0.96)` + `opacity: 0` (never `scale(0)`).
  - **Tactile press damping**: Interactive buttons respond to active press with `transform: scale(0.97)` and respect `@media (prefers-reduced-motion: reduce)`.

## Shapes

- **Concentric Corner Geometry**: Nested radii obey strict concentric stepping: `{rounded.lg}` (`14px` drawers/modals) → `{rounded.md}` (`10px` cards/tables) → `{rounded.sm}` (`6px` buttons/inputs) → `{rounded.xs}` (`4px` inline code/badges), with `{rounded.pill}` reserved strictly for status dots and compact policy markers.
- **Zero-Pill Metadata**: Never wrap static metadata (app version, node role, protocol, track, host/source identifiers, stream counters) in bordered capsule pills. Use quiet `·`-separated typography, `tabular-nums`, and subtle semantic dots. Restrict bordered pills strictly to compact high-signal policy/HTTP status markers (`Read-Only`, `403`, `policy_blocked`, `-33%`, effort caps, plan states).

## Components

- **Core Operational Surfaces**: Buttons (`{components.button-ink-white}`, `{components.button-accent-white}`, `{components.button-accent-dark}`, `{components.button-secondary-white}`, `{components.button-secondary-dark}`), inputs (`{components.input-white}`, `{components.input-dark}`), cards (`{components.card-white}`, `{components.card-paper}`, `{components.card-dark}`), geometric `ViewSkeleton` loaders, and actionable empty states.
- **Auth Gate (`data-cardo-entity="auth-gate"`)**: Centered `max-width: 400px` surface on `100dvh` canvas with the Cardo compass mark, Sentence Case headings (`Set up your Cardo workspace` / `Sign in to Cardo` / `Create your account`), and segmented mode tabs obeying `setup_required` and `registration_mode`. Configured Google, GitHub, and OIDC SSO links render crisp inline `currentColor` SVG marks (zero external assets, zero hardcoded colors, zero unconfigured dead buttons, zero email literals in placeholders or source).
- **Workspace Switcher (`data-cardo-entity="workspace-switcher"`)**: Ultra-compact header trigger (`30px` desktop / `44px` mobile, `min-width: 0` truncation) plus a `no-referrer` avatar/initials button opening `AccountDrawer`. The `--z-popover` menu lists workspaces with Zero-Pill `personal/team · role` metadata alongside `+ New workspace` and `Account & settings`.
- **Account Drawer (`data-cardo-entity="account-drawer"`)**: Built on `drawer-panel drawer-panel-wide` (Esc, scrim guard, Tab focus trap, full-width mobile) with 4 segmented sections (`Workspaces`, `Members`, `API Tokens`, `Resources`). Enforces RBAC visibility, 2-step inline confirmations on destructive member/token revocations, one-time copyable `.secret-callout` reveals for invite codes and `cardo_pat_*` tokens, instant client-side JSON validation for `WorkspaceResourcesDoc`, and active-session revocation.
- **Code-Split Bundle Budget**: Runtime dependencies remain strictly locked to `preact`. Lazy-load `AuthGate`, `AccountDrawer`, and `AiConnectView` via dynamic `import()` (with hover/focus chunk+data prefetch) so initial cold-wire load preserves Cardo's tight budget (`< 80 kB` raw / `< 28 kB` gzip-9 entry `index-*.js`; `< 130 kB` raw / `< 38 kB` gzip-9 initial cold load `index.html + index-*.css + index-*.js`; `< 165 kB` raw / `< 50 kB` gzip-9 total `web/dist` across all lazy chunks + CSS) with compile-time gzip-9, `ETag`/`304`, and immutable `/assets/*` caching.

## Do's and Don'ts

- **Do**: Keep 90%+ surfaces calm neutral, use `{colors.research-blue-light}` / `{colors.research-blue-dark}` as Cardo's sole brand accent, keep all text ≥ 4.5:1 WCAG AA, use `tabular-nums` for telemetry, and validate every UI change with real headless Chromium 2× DPR dual-theme screenshots.
- **Do**: Enforce `web/test/design-craft.test.ts`, `web/test/guardrails.test.ts`, `web/test/resilience.test.ts`, and `node /home/ctyun/Workspaces/canon/l1-gates/check-design-md.mjs DESIGN.md` on every change.
- **Don't**: Never use `!important`, `transition: all`, `100vh`, `text-transform: uppercase`, external font/icon CDNs, hardcoded colors outside `tokens.css`, raw PII/emails in UI fixtures, or a fifth top-level navigation tab.
