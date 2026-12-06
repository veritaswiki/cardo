//! `cardo-probe` library:
//! - Minimal-footprint edge telemetry collection (CPU/steal%, memory, disks, systemd units, RSS)
//! - Incremental rotation-safe allowlisted file & journald log tailer with mandatory
//!   `cardo_core::redact::redact_text` BEFORE HMAC-SHA256 signing
//! - Exponential backoff state machine preventing hub reconnect storms
//! - Signed `socks5h://`-aware idle-gated incremental self-updater with `.bak` rollback

mod backoff;
mod tailer;
mod telemetry;
mod transport;

pub use backoff::BackoffState;
pub use tailer::{IncrementalLogTailer, LogFileSpec};
pub use telemetry::collect_heartbeat;
pub use transport::{
    build_probe_http_client, push_probe_cycle, resolve_hmac_secret, send_signed_json,
};
