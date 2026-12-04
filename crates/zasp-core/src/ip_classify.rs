//! Pure-Rust RFC-compliant IPv4/IPv6 parser and SSRF address classifier.
//!
//! Zero `std::net`, zero I/O, zero panics. Supports decimal, hex, octal, and shorthand IPv4,
//! compressed/expanded IPv6, IPv4-mapped/compatible/translated IPv6, NAT64 (`64:ff9b::`),
//! 6to4 (`2002::/16`), and Teredo (`2001:0000::/32`).

/// Parsed IP address (v4 or v6) without depending on `std::net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedIp {
    V4([u8; 4]),
    V6([u16; 8]),
}

/// Parse an IPv4 (lenient POSIX/WHATWG forms) or IPv6 (optionally bracketed) address literal.
pub fn parse_ip(raw: &str) -> Option<ParsedIp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains(':') {
        return parse_ipv6(trimmed).map(ParsedIp::V6);
    }
    parse_ipv4_lenient(trimmed).map(ParsedIp::V4)
}

/// Return true if `ip` belongs to a loopback, private, link-local, metadata, CGNAT,
/// unspecified, multicast, or reserved address space.
pub fn is_blocked_ip(ip: ParsedIp) -> bool {
    match ip {
        ParsedIp::V4(octets) => is_blocked_ipv4(octets),
        ParsedIp::V6(segs) => is_blocked_ipv6(segs),
    }
}

/// Return true if a hostname or IP literal targets loopback, internal, metadata, or private space.
pub fn is_blocked_hostname(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }

    if let Some(ip) = parse_ip(trimmed) {
        return is_blocked_ip(ip);
    }

    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".localdomain")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".svc")
        || normalized.ends_with(".svc.cluster.local")
    {
        return true;
    }

    matches!(
        normalized.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "ip6-localhost"
            | "ip6-loopback"
    )
}

/// Classify a 4-octet IPv4 address against private/special/metadata ranges.
pub fn is_blocked_ipv4(octets: [u8; 4]) -> bool {
    let [a, b, c, _d] = octets;
    // 0.0.0.0/8 (unspecified / "this network")
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT & Alibaba Cloud metadata 100.100.100.200)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 127.0.0.0/8 (RFC 1122 loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (RFC 3927 link-local & AWS/GCP/Azure/ECS IMDS)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if a >= 224 {
        return true;
    }
    false
}

/// Classify an 8-hextet IPv6 address, unwrapping mapped/translated/NAT64/6to4/Teredo IPv4.
pub fn is_blocked_ipv6(segs: [u16; 8]) -> bool {
    // Unspecified `::` and loopback `::1`
    if segs == [0, 0, 0, 0, 0, 0, 0, 0] || segs == [0, 0, 0, 0, 0, 0, 0, 1] {
        return true;
    }
    // IPv4-mapped `::ffff:0:0/96`
    if segs[0..6] == [0, 0, 0, 0, 0, 0xffff] {
        return is_blocked_ipv4(hextets_to_ipv4(segs[6], segs[7]));
    }
    // IPv4-translated `::ffff:0:0:0/96` (RFC 2765)
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return is_blocked_ipv4(hextets_to_ipv4(segs[6], segs[7]));
    }
    // Deprecated IPv4-compatible `::/96`
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return is_blocked_ipv4(hextets_to_ipv4(segs[6], segs[7]));
    }
    // NAT64 well-known `64:ff9b::/96` and local-use `64:ff9b:1::/48`
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 1 {
            return true;
        }
        if segs[2..6] == [0, 0, 0, 0] {
            return is_blocked_ipv4(hextets_to_ipv4(segs[6], segs[7]));
        }
    }
    // 6to4 `2002::/16` (RFC 3056) embeds IPv4 in segs[1..=2]
    if segs[0] == 0x2002 {
        return is_blocked_ipv4(hextets_to_ipv4(segs[1], segs[2]));
    }
    // Teredo `2001:0000::/32` (RFC 4380) embeds bitwise-inverted client IPv4 in segs[6..=7]
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let inverted = hextets_to_ipv4(!segs[6], !segs[7]);
        if is_blocked_ipv4(inverted) {
            return true;
        }
        let server = hextets_to_ipv4(segs[2], segs[3]);
        if is_blocked_ipv4(server) {
            return true;
        }
    }
    // Unique Local Address `fc00::/7` (includes `fc00::1`, `fd00::1`, `fd00:ec2::254` AWS IMDS)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local `fe80::/10` and deprecated site-local `fec0::/10`
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Multicast `ff00::/8`
    if (segs[0] & 0xff00) == 0xff00 {
        return true;
    }
    // Discard-only `100::/64` (RFC 6666)
    if segs[0..4] == [0x0100, 0, 0, 0] {
        return true;
    }
    false
}

fn hextets_to_ipv4(hi: u16, lo: u16) -> [u8; 4] {
    [
        (hi >> 8) as u8,
        (hi & 0xff) as u8,
        (lo >> 8) as u8,
        (lo & 0xff) as u8,
    ]
}

/// Parse IPv4 in dotted-quad, shorthand (1/2/3 parts), decimal, hex (`0x`), or octal (`0`).
pub fn parse_ipv4_lenient(raw: &str) -> Option<[u8; 4]> {
    let trimmed = raw.trim().strip_suffix('.').unwrap_or(raw.trim());
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }

    let mut nums = [0u64; 4];
    for (idx, part) in parts.iter().enumerate() {
        nums[idx] = parse_ipv4_part(part)?;
    }

    let packed: u32 = match parts.len() {
        1 => {
            if nums[0] > u64::from(u32::MAX) {
                return None;
            }
            nums[0] as u32
        }
        2 => {
            if nums[0] > 0xff || nums[1] > 0x00ff_ffff {
                return None;
            }
            ((nums[0] as u32) << 24) | (nums[1] as u32)
        }
        3 => {
            if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff {
                return None;
            }
            ((nums[0] as u32) << 24) | ((nums[1] as u32) << 16) | (nums[2] as u32)
        }
        4 => {
            if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xff || nums[3] > 0xff {
                return None;
            }
            ((nums[0] as u32) << 24)
                | ((nums[1] as u32) << 16)
                | ((nums[2] as u32) << 8)
                | (nums[3] as u32)
        }
        _ => return None,
    };

    Some(packed.to_be_bytes())
}

fn parse_ipv4_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return u64::from_str_radix(part, 8).ok();
        }
        return None;
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parse an RFC 4291 IPv6 literal (with optional `[...]` brackets, zone ID, and IPv4 tail).
pub fn parse_ipv6(raw: &str) -> Option<[u16; 8]> {
    let mut s = raw.trim();
    if let Some(inner) = s.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        s = inner;
    }
    // Strip optional zone identifier (`%eth0` or `%25eth0`).
    if let Some(zone_idx) = s.find('%') {
        s = s.get(..zone_idx)?;
    }
    if s.is_empty() || !s.contains(':') {
        return None;
    }

    let (left_str, right_str, has_compress) = if let Some(idx) = s.find("::") {
        let left = s.get(..idx)?;
        let right = s.get(idx + 2..)?;
        // Only one `::` compression is valid in IPv6.
        if right.contains("::") {
            return None;
        }
        (left, right, true)
    } else {
        (s, "", false)
    };

    let left = parse_ipv6_half(left_str, !has_compress)?;
    let right = if has_compress {
        parse_ipv6_half(right_str, true)?
    } else {
        Vec::new()
    };

    if has_compress {
        if left.len() + right.len() > 7 {
            return None;
        }
        let mut out = [0u16; 8];
        for (idx, &val) in left.iter().enumerate() {
            out[idx] = val;
        }
        let right_start = 8 - right.len();
        for (idx, &val) in right.iter().enumerate() {
            out[right_start + idx] = val;
        }
        Some(out)
    } else {
        if left.len() != 8 {
            return None;
        }
        let mut out = [0u16; 8];
        out.copy_from_slice(&left);
        Some(out)
    }
}

fn parse_ipv6_half(half: &str, allow_ipv4_tail: bool) -> Option<Vec<u16>> {
    if half.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = half.split(':').collect();
    let mut out = Vec::with_capacity(parts.len() + 1);

    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        let is_last = idx + 1 == parts.len();
        if is_last && allow_ipv4_tail && part.contains('.') {
            let v4 = parse_ipv4_lenient(part)?;
            out.push(((v4[0] as u16) << 8) | (v4[1] as u16));
            out.push(((v4[2] as u16) << 8) | (v4[3] as u16));
        } else {
            if part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u16::from_str_radix(part, 16).ok()?);
        }
    }
    Some(out)
}
