//! Safe-Rust zeroizing secret string wrapper (`Drop` wipe + redacted Debug, `#![forbid(unsafe_code)]` compliant).

use std::fmt;
use std::hint::black_box;
use std::ops::Deref;
use std::sync::atomic::{Ordering, compiler_fence};

#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingString {
    bytes: Vec<u8>,
}

impl ZeroizingString {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            bytes: secret.into().into_bytes(),
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        self.bytes.fill(0);
        black_box(&self.bytes);
        compiler_fence(Ordering::SeqCst);
        self.bytes.clear();
    }
}
