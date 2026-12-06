# Cardo Explicit Boundaries (`IMPOSSIBLE.md`)

1. **No Multi-Node Distributed Consensus / Active-Active Raft**:
   - Cardo is a single-host Yang/Yin microkernel backed by local SQLite WAL; multi-node state replication is out of scope (peer awareness is read-only Tailscale mesh metadata).
2. **No Built-In Secret Vault Encryption**:
   - Cardo consumes secrets via declarative `file:...#env:...` or Clavis leases and redacts logs/responses; key generation, rotation, and KMS custody belong to `clavis`.
3. **No Runtime On-The-Fly Vite Bundling**:
   - The Rust binary embeds `web/dist/` at compile time (`rust-embed`); `web/dist/` must be built beforehand via `npm --prefix web run build` (enforced by `cardo-kernel/build.rs`).
