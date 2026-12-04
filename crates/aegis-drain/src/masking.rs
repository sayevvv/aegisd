use std::borrow::Cow;

pub const WILDCARD: &str = "<*>";
pub const MASK_IP: &str = "<IP>";
pub const MASK_UUID: &str = "<UUID>";
pub const MASK_HEX: &str = "<HEX>";
pub const MASK_NUM: &str = "<NUM>";
pub const MASK_TS: &str = "<TS>";
pub const MASK_PATH: &str = "<PATH>";

/// Masks dynamic variables (IPs, UUIDs, hex values, numbers, timestamps, paths)
/// using zero-regex byte inspection for high-throughput hot paths.
#[inline]
pub fn mask_token(raw: &str) -> Cow<'_, str> {
    let trimmed =
        raw.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']'));
    if trimmed.is_empty() {
        return Cow::Borrowed(raw);
    }

    // Fast path: purely alphabetic ASCII tokens (vast majority of log words) never need masking.
    let bytes = trimmed.as_bytes();
    let mut has_digit = false;
    let mut has_special = false;
    let mut eq_pos: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if b == b'=' && eq_pos.is_none() {
            eq_pos = Some(i);
            has_special = true;
        } else if matches!(b, b'/' | b':' | b'.' | b'-') {
            has_special = true;
        }
    }

    if !has_digit && !has_special {
        return Cow::Borrowed(trimmed);
    }

    // Handle `key=value` tokens by masking the value side while preserving the static key.
    if let Some(pos) = eq_pos
        && pos > 0
        && pos + 1 < trimmed.len()
    {
        let key = &trimmed[..pos];
        let val = &trimmed[pos + 1..];
        if key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            && let Some(masked_val) = classify_scalar(val)
        {
            let mut out = String::with_capacity(key.len() + 1 + masked_val.len());
            out.push_str(key);
            out.push('=');
            out.push_str(masked_val);
            return Cow::Owned(out);
        }
    }

    if let Some(masked) = classify_scalar(trimmed) {
        return Cow::Borrowed(masked);
    }

    Cow::Borrowed(trimmed)
}

/// Tokenizes a log line on ASCII whitespace and appends masked tokens into `out`,
/// reusing `out`'s existing allocation across calls.
#[inline]
pub fn tokenize_and_mask_into<'a>(line: &'a str, out: &mut Vec<Cow<'a, str>>) {
    out.clear();
    for tok in line.split_ascii_whitespace() {
        if !tok.is_empty() {
            out.push(mask_token(tok));
        }
    }
}

#[inline]
fn classify_scalar(tok: &str) -> Option<&'static str> {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    if is_path(bytes) {
        return Some(MASK_PATH);
    }
    if is_uuid(bytes) {
        return Some(MASK_UUID);
    }
    if is_timestamp(bytes) {
        return Some(MASK_TS);
    }
    if is_ipv4_or_hostport(bytes) || is_ipv6(bytes) {
        return Some(MASK_IP);
    }
    if is_hex(bytes) {
        return Some(MASK_HEX);
    }
    if is_number_or_quantity(bytes) {
        return Some(MASK_NUM);
    }
    None
}

#[inline]
pub fn is_masked_or_has_digit(tok: &str) -> bool {
    matches!(
        tok,
        WILDCARD | MASK_IP | MASK_UUID | MASK_HEX | MASK_NUM | MASK_TS | MASK_PATH
    ) || tok.bytes().any(|b| b.is_ascii_digit())
}

#[inline]
fn is_path(b: &[u8]) -> bool {
    if b.len() < 2 {
        return false;
    }
    if b[0] == b'/' && b[1] != b'/' {
        return true;
    }
    if b.starts_with(b"./") || b.starts_with(b"../") {
        return true;
    }
    false
}

#[inline]
fn is_uuid(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[inline]
fn is_timestamp(b: &[u8]) -> bool {
    // ISO date `YYYY-MM-DD` or RFC3339 `YYYY-MM-DDTHH:MM:SS...`
    if b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    // Time-of-day `HH:MM:SS` or `HH:MM:SS.mmm`
    if b.len() >= 8
        && b[2] == b':'
        && b[5] == b':'
        && b[0..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[6..8].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    false
}

#[inline]
fn is_ipv4_or_hostport(b: &[u8]) -> bool {
    // Strip optional `:port` suffix.
    let ip_part = match b.iter().rposition(|&c| c == b':') {
        Some(pos) => {
            let port = &b[pos + 1..];
            if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
                return false;
            }
            &b[..pos]
        }
        None => b,
    };

    if ip_part.len() < 7 || ip_part.len() > 15 {
        return false;
    }

    let mut octets = 0u8;
    let mut cur: u16 = 0;
    let mut digits = 0u8;

    for &ch in ip_part {
        if ch == b'.' {
            if digits == 0 || cur > 255 {
                return false;
            }
            octets += 1;
            cur = 0;
            digits = 0;
        } else if ch.is_ascii_digit() {
            if digits >= 3 {
                return false;
            }
            cur = cur * 10 + u16::from(ch - b'0');
            digits += 1;
        } else {
            return false;
        }
    }

    octets == 3 && digits > 0 && cur <= 255
}

#[inline]
fn is_ipv6(b: &[u8]) -> bool {
    if b.len() < 3 || b.len() > 45 {
        return false;
    }
    let mut colons = 0usize;
    let mut has_hex = false;
    for &ch in b {
        if ch == b':' {
            colons += 1;
        } else if ch.is_ascii_hexdigit() || ch == b'.' {
            has_hex = true;
        } else {
            return false;
        }
    }
    colons >= 2 && has_hex
}

#[inline]
fn is_hex(b: &[u8]) -> bool {
    if b.len() >= 3 && b[0] == b'0' && (b[1] == b'x' || b[1] == b'X') {
        return b[2..].iter().all(u8::is_ascii_hexdigit);
    }
    if b.len() >= 8 && b.iter().all(u8::is_ascii_hexdigit) {
        // Require at least one digit and at least one hex letter so plain numbers become <NUM>
        // and plain English words like "deadbeef" without digits don't falsely mask.
        let has_digit = b.iter().any(u8::is_ascii_digit);
        let has_alpha = b.iter().any(|c| matches!(c, b'a'..=b'f' | b'A'..=b'F'));
        return has_digit && has_alpha;
    }
    false
}

#[inline]
fn is_number_or_quantity(b: &[u8]) -> bool {
    let mut i = 0;
    if matches!(b[0], b'+' | b'-') {
        i = 1;
    }
    if i >= b.len() || !b[i].is_ascii_digit() {
        return false;
    }

    let mut seen_dot = false;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() {
            i += 1;
        } else if c == b'.' && !seen_dot && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
            seen_dot = true;
            i += 1;
        } else {
            break;
        }
    }

    if i == b.len() {
        return true;
    }

    // Allow common telemetry unit suffixes (ms, s, us, ns, B, KB, MB, GB, KiB, MiB, GiB, %).
    matches!(
        &b[i..],
        b"%" | b"s"
            | b"ms"
            | b"us"
            | b"ns"
            | b"m"
            | b"h"
            | b"B"
            | b"b"
            | b"kB"
            | b"KB"
            | b"MB"
            | b"GB"
            | b"TB"
            | b"KiB"
            | b"MiB"
            | b"GiB"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_all_required_dynamic_token_types() {
        assert_eq!(mask_token("192.168.1.42"), MASK_IP);
        assert_eq!(mask_token("10.0.0.5:5432"), MASK_IP);
        assert_eq!(mask_token("2001:db8::1"), MASK_IP);
        assert_eq!(
            mask_token("550e8400-e29b-41d4-a716-446655440000"),
            MASK_UUID
        );
        assert_eq!(mask_token("0xdeadbeef"), MASK_HEX);
        assert_eq!(mask_token("a1b2c3d4e5f6"), MASK_HEX);
        assert_eq!(mask_token("404"), MASK_NUM);
        assert_eq!(mask_token("250.5ms"), MASK_NUM);
        assert_eq!(mask_token("2026-12-04T10:15:30Z"), MASK_TS);
        assert_eq!(mask_token("10:15:30.123"), MASK_TS);
        assert_eq!(mask_token("/var/log/nginx/error.log"), MASK_PATH);
        assert_eq!(mask_token("latency=145ms"), "latency=<NUM>");
        assert_eq!(mask_token("client=10.1.2.3"), "client=<IP>");
        assert_eq!(mask_token("connection"), "connection");
    }
}
