use super::apply::write_staged_executable;
use super::{DELTA_MIN_BYTES, IO_BUF_BYTES, MAX_BINARY_BYTES};
use crate::crypto::{constant_time_str_eq, sha256_hex, verify_ed25519_hex};
use anyhow::{Context, Result, bail};
use qbsdiff::{Bsdiff, Bspatch};
use std::io::Cursor;
use std::path::Path;

pub fn create_delta(old_bytes: &[u8], new_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut patch = Vec::new();
    Bsdiff::new(old_bytes, new_bytes)
        .compare(Cursor::new(&mut patch))
        .context("failed generating bsdiff40 delta patch")?;
    Ok(patch)
}

pub fn apply_delta(
    old_bytes: &[u8],
    delta_bytes: &[u8],
    expected_target_sha256: &str,
    publisher_pubkey_hex: &str,
    target_sig_hex: &str,
    delta_sig_hex: Option<&str>,
) -> Result<Vec<u8>> {
    if expected_target_sha256.len() != 64
        || !expected_target_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        bail!("invalid expected target sha256");
    }

    if let Some(sig) = delta_sig_hex {
        verify_ed25519_hex(publisher_pubkey_hex, delta_bytes, sig)
            .context("delta patch Ed25519 signature verification failed")?;
    }

    let patcher = Bspatch::new(delta_bytes)
        .context("failed parsing bsdiff40 patch header")?
        .buffer_size(IO_BUF_BYTES)
        .delta_min(DELTA_MIN_BYTES);

    let hinted = patcher.hint_target_size();
    if hinted == 0 || hinted > MAX_BINARY_BYTES {
        bail!("delta patch target size {hinted} exceeds safety bounds");
    }

    let mut patched = Vec::with_capacity(hinted as usize);
    patcher
        .apply(old_bytes, &mut patched)
        .context("failed applying bsdiff40 delta patch")?;

    if patched.len() as u64 != hinted {
        bail!(
            "patched size mismatch: header hinted {hinted}, got {}",
            patched.len()
        );
    }

    let actual_sha = sha256_hex(&patched);
    if !constant_time_str_eq(&actual_sha, &expected_target_sha256.to_ascii_lowercase()) {
        bail!(
            "patched artifact sha256 mismatch: expected {expected_target_sha256}, got {actual_sha}"
        );
    }

    verify_ed25519_hex(publisher_pubkey_hex, &patched, target_sig_hex)
        .context("patched artifact Ed25519 signature verification failed")?;

    Ok(patched)
}

#[allow(clippy::too_many_arguments)]
pub fn apply_delta_to_staged_file(
    old_bytes: &[u8],
    delta_bytes: &[u8],
    staged_path: &Path,
    expected_size: u64,
    expected_sha256: &str,
    publisher_pubkey_hex: &str,
    target_sig_hex: &str,
    delta_sig_hex: Option<&str>,
) -> Result<()> {
    let patched = apply_delta(
        old_bytes,
        delta_bytes,
        expected_sha256,
        publisher_pubkey_hex,
        target_sig_hex,
        delta_sig_hex,
    )?;
    if patched.len() as u64 != expected_size {
        bail!(
            "patched artifact size mismatch: expected {expected_size}, got {}",
            patched.len()
        );
    }
    write_staged_executable(staged_path, &patched)
}
