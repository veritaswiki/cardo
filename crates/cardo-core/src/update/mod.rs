mod apply;
mod delta;
mod http;
mod idle_gate;
mod release;
#[cfg(test)]
mod tests;

pub use apply::*;
pub use delta::*;
pub use http::*;
pub use idle_gate::*;
pub use release::*;

pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
pub const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS";
pub(super) const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub(super) const IO_BUF_BYTES: usize = 64 * 1024;
pub(super) const DELTA_MIN_BYTES: usize = 16 * 1024;
