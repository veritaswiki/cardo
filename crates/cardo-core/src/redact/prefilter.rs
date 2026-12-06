use super::patterns::{KEY_PREV_OK, TRIGGER_TABLE};

#[inline(always)]
pub(super) fn is_sensitive_key_suffix3(suf: [u8; 3]) -> bool {
    matches!(
        &suf,
        b"key" | b"ken" | b"ret" | b"ord" | b"swd" | b"ase" | b"ion" | b"kie" | b"ier" | b"uth"
    )
}

#[inline(always)]
fn has_11_digit_mobile_at(bytes: &[u8], i: usize) -> bool {
    let len = bytes.len();
    if i + 11 > len {
        return false;
    }
    let next = bytes[i + 1];
    if next >= 0x80 {
        return true;
    }
    if !(b'3'..=b'9').contains(&next) {
        return false;
    }
    // Fast rejection: the 11th byte of an ASCII 11-digit number (or any byte
    // within a multi-byte UTF-8 digit sequence) must be an ASCII digit or >=0x80.
    let tail = bytes[i + 10];
    if !tail.is_ascii_digit() && tail < 0x80 {
        return false;
    }
    let mut j = i + 2;
    let end = i + 11;
    while j < end {
        let bj = bytes[j];
        if bj >= 0x80 {
            return true;
        }
        if !bj.is_ascii_digit() {
            return false;
        }
        j += 1;
    }
    true
}

pub(super) fn has_11_digit_mobile_trigger(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'1' && has_11_digit_mobile_at(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

#[cold]
#[inline(never)]
fn check_key_suffix_slow(bytes: &[u8], i: usize) -> bool {
    let mut end = i;
    while end > 0 {
        let b = bytes[end - 1];
        if b.is_ascii_whitespace() || b == 0x0b {
            end -= 1;
        } else if b >= 0x80 {
            return true;
        } else {
            break;
        }
    }
    if end > 0 && matches!(bytes[end - 1], b'"' | b'\'') {
        end -= 1;
    }
    if end >= 3 {
        let a = bytes[end - 3];
        let b = bytes[end - 2];
        let c = bytes[end - 1];
        if (a | b | c) >= 0x80 {
            return true;
        }
        return is_sensitive_key_suffix3([a | 0x20, b | 0x20, c | 0x20]);
    }
    false
}

#[cold]
#[inline(never)]
fn check_hyphen_prefix_slow(bytes: &[u8], i: usize) -> bool {
    match [bytes[i - 2], bytes[i - 1]] {
        [b's', b'k'] => true,
        [b'p', b's'] => i >= 3 && bytes[i - 3] == b'o',
        [b'e', b'y'] => i >= 5 && bytes.get(i - 5..i) == Some(b"tskey".as_slice()),
        [b'd', b'o'] => i >= 5 && bytes.get(i - 5..i) == Some(b"cardo".as_slice()),
        [b'x', _] => i >= 4 && bytes[i - 4] == b'x' && bytes[i - 3] == b'o',
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn check_underscore_prefix_slow(bytes: &[u8], i: usize) -> bool {
    match [bytes[i - 2], bytes[i - 1]] {
        [b'c', b'f'] | [b's', b'k'] => true,
        [b'h', b'p'] | [b'h', b'o'] => i >= 3 && bytes[i - 3] == b'g',
        [b'p', b's'] => i >= 3 && bytes[i - 3] == b'o',
        [b'e', b'y'] => i >= 5 && bytes.get(i - 5..i) == Some(b"tskey".as_slice()),
        [b'd', b'o'] => i >= 5 && bytes.get(i - 5..i) == Some(b"cardo".as_slice()),
        [b'a', b't'] => i >= 10 && bytes.get(i - 10..i) == Some(b"github_pat".as_slice()),
        _ => false,
    }
}

/// Ultra-fast single-pass ASCII byte prefilter proving whether `input` can
/// possibly match ANY built-in redaction pattern (zero false negatives;
/// conservatively returns `true` when non-ASCII bytes could interact with
/// Unicode `\s`, `\d`, or case folding).
#[inline(always)]
pub(super) fn might_contain_secret(input: &str) -> bool {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let tag = TRIGGER_TABLE[bytes[i] as usize];
        if tag != 0 {
            match tag {
                // 1: `@` -> email or URL userinfo
                1 => return true,
                // 2: `+` -> international phone `+\d...`
                2 => {
                    if i + 1 < len && (bytes[i + 1].is_ascii_digit() || bytes[i + 1] >= 0x80) {
                        return true;
                    }
                }
                // 3: `:` or `=` -> headers, quoted/unquoted sensitive keys
                3 => {
                    if i > 0
                        && KEY_PREV_OK[bytes[i - 1] as usize] != 0
                        && check_key_suffix_slow(bytes, i)
                    {
                        return true;
                    }
                }
                // 4: `-` -> PEM `-----` or hyphenated token prefix (`sk-`, `ops-`, `tskey-`, `cardo-`, `xox?-`)
                4 => {
                    if i + 1 < len && bytes[i + 1] == b'-' {
                        return true;
                    }
                    if i >= 2
                        && i + 10 < len
                        && matches!(bytes[i - 2], b's' | b'p' | b'e' | b'd' | b'x')
                        && check_hyphen_prefix_slow(bytes, i)
                    {
                        return true;
                    }
                }
                // 5: `_` -> underscore token prefix (`ghp_`, `gho_`, `github_pat_`, `cf_`, `sk_`, `ops_`, `tskey_`, `cardo_`)
                5 => {
                    if i >= 2
                        && i + 12 < len
                        && matches!(bytes[i - 1], b'f' | b'k' | b'p' | b'o' | b's' | b'y' | b't')
                        && matches!(bytes[i - 2], b'c' | b's' | b'h' | b'p' | b'e' | b'd' | b'a')
                        && check_underscore_prefix_slow(bytes, i)
                    {
                        return true;
                    }
                }
                // 6: `J` -> JWT `eyJ...`
                6 => {
                    if i >= 2 && i + 23 < len && bytes[i - 2] == b'e' && bytes[i - 1] == b'y' {
                        return true;
                    }
                }
                // 7: `b`/`B` -> `Bearer ` / `Basic ` (case-insensitive)
                7 => {
                    if i + 6 <= len {
                        let b1 = bytes[i + 1];
                        let b1_low = b1 | 0x20;
                        if b1_low == b'e' || b1_low == b'a' || b1 >= 0x80 {
                            let b2 = bytes[i + 2];
                            if (b1 | b2) >= 0x80 {
                                return true;
                            }
                            if (i + 7 <= len
                                && bytes
                                    .get(i..i + 6)
                                    .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer")))
                                || bytes
                                    .get(i..i + 5)
                                    .is_some_and(|s| s.eq_ignore_ascii_case(b"basic"))
                            {
                                return true;
                            }
                        }
                    }
                }
                // 8: `z` -> Google API key `AIza...`
                8 => {
                    if i >= 2
                        && i + 22 <= len
                        && bytes[i - 2] == b'A'
                        && bytes[i - 1] == b'I'
                        && bytes[i + 1] == b'a'
                    {
                        return true;
                    }
                }
                // 9: `1` -> 11-digit mobile `1[3-9]\d{9}`
                9 if has_11_digit_mobile_at(bytes, i) => return true,
                _ => {}
            }
        }
        i += 1;
    }

    false
}
