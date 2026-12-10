mod ed25519;
mod fs_secure;
mod primitives;
mod replay;
#[cfg(test)]
mod tests;

pub use ed25519::{
    generate_ed25519_keypair, sign_ed25519_hex, verify_ed25519_hex, verify_ed25519_pubkey_hex,
};
pub use fs_secure::{
    atomic_write_file_mode, ensure_dir_0700, set_file_0600, sha256_file, verify_mode_0600,
    write_file_0600,
};
pub use primitives::{
    base64url_decode, base64url_encode, constant_time_eq, constant_time_str_eq,
    generate_prefixed_token, hash_password_argon2id, hash_token_sha256_hex, hmac_sha256_b64url,
    pkce_s256_challenge, random_base64url, sha256_digest, sha256_hex, verify_password_argon2id,
};
pub use replay::{
    DEFAULT_PROBE_REPLAY_WINDOW_SECS, MAX_REPLAY_ENTRIES, MAX_REPLAY_NONCE_BYTES, ReplayGuard,
    sign_probe_payload, verify_probe_payload,
};
