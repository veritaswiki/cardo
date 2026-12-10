//! `cardo-core` — Zero-cycle foundation for the Cardo unified personal network,
//! ops, and AI hub microkernel.
//!
//! Architectural invariants:
//! - MUST NOT depend on `axum`, `rusqlite`, or UI crates.
//! - Defines the Three Core Primitives (`Endpoint`, `Policy`, `StreamEvent`) and
//!   all stable wire DTOs shared across `cardo-modules`, `cardo-kernel`,
//!   `cardo-probe`, and `web/`.
//! - Defines the 8 orthogonal Bagua capability slot traits (`module` / `traits`).

pub mod anomaly;
pub mod config;
pub mod crypto;
pub mod exec;
pub mod model;
pub mod module;
pub mod redact;
pub mod telemetry;
pub mod update;

/// Alias matching architecture documentation references to `cardo_core::traits`.
pub mod traits {
    pub use crate::module::*;
}

/// Workspace semantic version of Cardo.
pub const CARDO_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod zeroize_secret;
pub use zeroize_secret::ZeroizingString;
