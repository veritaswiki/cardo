# Cardo

[Architecture](docs/ARCHITECTURE.md) · [Benchmarks](BENCHMARKS.md) · [Scorecard](benchmarks/scorecard-p0-2b.json) · [Design](DESIGN.md) · [Engineering Contract](AGENTS.md) · [Example Config](cardo.example.yaml)

Cardo is a single-operator Rust microkernel that unifies personal network routing, multi-host telemetry, and a 9-route MCP/Model gateway behind a lock-free Yang/Yin dual-plane runtime (`7.22 MiB` release binary, `13.82 MiB` steady `VmRSS`).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cardo-arch-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/cardo-arch-light.svg">
  <img alt="Cardo Microkernel Architecture — Yang/Yin Dual-Plane Hub, AiPipe 9-Route MCP/Model Gateway, Hot-Swappable Clavis/Vault SPI, and Loosely Coupled Upstreams" src="docs/assets/cardo-arch-light.svg" width="1200">
</picture>

## Architecture at a Glance

- **Single-Operator Microkernel (`cardo-kernel`)**: Splits hot-path traffic (`Yang` plane: lock-free `ArcSwap<RuntimeState>` and `ArcSwap<OperatorTokenTable>`) from storage, probing, and self-updates (`Yin` plane: SQLite WAL 256-row batching, 3-tier `read`/`plan`/`apply` Control MCP, and idle `bsdiff40` + Ed25519 self-updater). Bounded async pulse channels guarantee Yin work never blocks Yang traffic.
- **`AiPipe` 9-Route MCP & Model Gateway**: Routes `/mcp*`, `/gemini/*/mcp`, `/agy/*/mcp`, `/mcp/oauth`, and `/v1/*` with fail-closed `AmpJwt` (RS256/JWKS), `OAuth21` (PKCE/DCR/RFC 8707), and `StaticBearer` + `required_scope` enforcement (`403 insufficient_scope`), single-frame `unwrap_sse_json` (`text/event-stream` → `application/json`), uniform `OPTIONS` CORS preflight (`204`), and Prompt-Cache byte-order preservation.
- **Hot-Swappable `SecretProvider` / `IdentityProvider` SPI (`cardo-modules/spi`)**: Defaults to `Clavis /api/v1/gateway/*` (with OIDC and HTTP `202` WebAuthn approval hold) alongside pluggable `op://`, `bw://`, and `0600`-enforced `env:` / `file:` vault references.
- **Loosely Coupled External Integrations**: Connects to `Nowledge Mem`, `Patch-Verify`, and standard MCP/HTTP memory or tool upstreams strictly over typed profiles with zero core-kernel coupling, and runs on Linux (`x86_64`), macOS (`aarch64`/`x86_64`), and Android (`aarch64` Plan-2 zero-`VpnService` loopback).

## Measured Boundaries & Benchmark Summary

All figures below are captured from reproducible local loopback runs (zero fabricated numbers, zero host service disruption). Full 7-section methodology and chaos tables live in [`BENCHMARKS.md`](BENCHMARKS.md).

| Anchor | Milestone | Exact SHA | Binary / Wire | Steady `VmRSS` | Verified Boundary / Result |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `#1` | Baseline Milestone 1 (`v0.1.0`) | `8ae9a63` | `8.03 MiB` bin | `13.56 MiB` | `cardo-probe` `6.51 MiB` (`1` thread); initial Yang/Yin split |
| `#2` | Governance Convergence (`B0`–`B6`) | `b9a3cab` | `8.28 MiB` bin | `14.11 MiB` | 4-crate acyclic DAG; golden Rust↔TS wire lock; `10/10` E2E |
| `#3` | Perf & Chaos Wave (`P1-A` + `P1-B`) | `35e1596` | `6.81 MiB` / `30.0 KiB` UI gz | `13.56 MiB` | `1,883 req/s`; `26.26 MiB` chaos peak (`< 35 MiB`); `0` dropped pulses |
| `#4` | Single-Operator SPI & 9-Route Cutover | `80a2274759f2` | `7.22 MiB` bin | `13.82 MiB` | `P0-2b` `9/9` routes isolated: `403 insufficient_scope`, SSE unwrap, `204` CORS, RS256 `200`/`401`, Prompt-Cache byte order |

## Quick Start

```bash
# 1. Build release binaries
cargo build --release --workspace

# 2. Copy and adapt the redacted configuration template (0600 secrets only)
cp cardo.example.yaml cardo.yaml

# 3. Run the verification gates (Rust L1, clippy, workspace tests, P0-2b isolation)
bash scripts/check-rust-l1.sh crates
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p cardo-kernel --test p0_2b_gateway_9route_isolation -- --nocapture
node scripts/check-governance.mjs
```

## Non-Goals & External Boundaries

| System | Role | Boundary with Cardo |
| :--- | :--- | :--- |
| **Tailscale** | L3/L4 WireGuard mesh & direct transport | Preserved as-is; Cardo never reimplements a VPN and only observes topology/probes |
| **Cloudflare** | Public edge (Tunnel / Access / DNS) | Cooperates via edge ingress; Cardo does not replicate the Cloudflare control plane |
| **Magpie** | Southbound model pool & subscription engine | Strictly independent (never touch Magpie `agy` plugins); Cardo enforces northbound aliases and effort caps |
| **Clavis** | Identity provider, vault & WebAuthn approvals | Cardo does not store raw passwords; consumes `Clavis /api/v1/gateway/*` via hot-swappable SPI |
| **Nowledge Mem / External Memory MCPs** | AI memory sources of truth | Zero core-kernel coupling; attached optionally via standard `AiPipe` / `Portal` MCP/HTTP profiles |
| **Lectio / Animus** | Upper-layer apps & agent harnesses | Consume Cardo as a single authenticated network, model, and MCP gateway |

## Docs Index

- [`BENCHMARKS.md`](BENCHMARKS.md) — 7-section empirical benchmark paper & `P0-2b` 9-route isolation analysis
- [`benchmarks/scorecard-p0-2b.json`](benchmarks/scorecard-p0-2b.json) — Machine-readable `P0-2b` 9-route isolation scorecard
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Complete Yang/Yin microkernel & Bagua 8-slot specification
- [`DESIGN.md`](DESIGN.md) — Embedded Preact desktop UI craft constitution (4 isolated views, zero CDN)
- [`docs/PLAN.md`](docs/PLAN.md) — Phased implementation roadmap and module ecosystem plan
- [`AGENTS.md`](AGENTS.md) — Rust L1 zero-error ratchet, security invariants, and required verification gates
- [`docs/governance/BENCHMARKS.md`](docs/governance/BENCHMARKS.md) — Historical `4b498e1` vs `35e1596` microbenchmark & chaos soak ledger
- [`cardo.example.yaml`](cardo.example.yaml) — Redacted declarative configuration template (`env:` / `file:` refs only)

## License

MIT
