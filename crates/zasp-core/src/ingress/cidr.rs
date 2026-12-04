//! Strict IPv4/IPv6 CIDR parser, prefix matcher, and trusted-proxy `X-Forwarded-For` resolver.
//!
//! Zero `std::net`, zero I/O, zero panics, WASM-safe.

use crate::ip_classify::{parse_ipv6, ParsedIp};

/// Parsed IPv4 or IPv6 CIDR block (single host is `/32` for IPv4 or `/128` for IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    /// Strictly parse an exact IPv4/IPv6 literal or CIDR block (`addr/prefix`).
    /// Rejects malformed addresses, out-of-range octets, negative or oversized prefixes,
    /// and non-standard shorthand/octal forms in policy files.
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("IP or CIDR entry must be non-empty".to_string());
        }

        let (addr_part, prefix_part) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };

        if addr_part.is_empty() {
            return Err(format!("invalid IP/CIDR '{raw}'"));
        }

        if addr_part.contains(':') {
            let segs =
                parse_ipv6(addr_part).ok_or_else(|| format!("invalid IPv6 address '{raw}'"))?;
            let prefix: u32 = match prefix_part {
                Some(p) => parse_prefix(p, 128, raw)?,
                None => 128,
            };
            // Normalize IPv4-mapped IPv6 CIDRs (`::ffff:a.b.c.d/96..128`) into V4 when exact/narrow.
            if prefix >= 96 && segs[0..6] == [0, 0, 0, 0, 0, 0xffff] {
                let v4_bits = ((u32::from(segs[6])) << 16) | u32::from(segs[7]);
                let v4_prefix = prefix - 96;
                let mask = v4_mask(v4_prefix);
                return Ok(Self::V4 {
                    network: v4_bits & mask,
                    mask,
                });
            }
            let bits = ipv6_to_u128(segs);
            let mask = v6_mask(prefix);
            return Ok(Self::V6 {
                network: bits & mask,
                mask,
            });
        }

        let octets =
            parse_strict_ipv4(addr_part).ok_or_else(|| format!("invalid IPv4 address '{raw}'"))?;
        let prefix: u32 = match prefix_part {
            Some(p) => parse_prefix(p, 32, raw)?,
            None => 32,
        };
        let bits = u32::from_be_bytes(octets);
        let mask = v4_mask(prefix);
        Ok(Self::V4 {
            network: bits & mask,
            mask,
        })
    }

    /// Return `true` when `ip` falls inside this CIDR block (unwrapping IPv4-mapped IPv6).
    pub fn contains(&self, ip: ParsedIp) -> bool {
        let normalized = normalize_ip(ip);
        match (*self, normalized) {
            (Self::V4 { network, mask }, ParsedIp::V4(octets)) => {
                (u32::from_be_bytes(octets) & mask) == network
            }
            (Self::V6 { network, mask }, ParsedIp::V6(segs)) => {
                (ipv6_to_u128(segs) & mask) == network
            }
            _ => false,
        }
    }
}

/// Parse an incoming client IP literal (supports strict IPv4, IPv6, bracketed IPv6, and `ip:port`).
pub fn parse_client_ip(raw: &str) -> Option<ParsedIp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Handle `[2001:db8::1]:443`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inner, _)) = rest.split_once(']') {
            return parse_ipv6(inner).map(ParsedIp::V6).map(normalize_ip);
        }
        return None;
    }

    // Handle IPv6 without port
    if trimmed.matches(':').count() >= 2 {
        return parse_ipv6(trimmed).map(ParsedIp::V6).map(normalize_ip);
    }

    // Handle `1.2.3.4:port` or plain `1.2.3.4`
    let addr = match trimmed.split_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        Some(_) => return None,
        None => trimmed,
    };
    parse_strict_ipv4(addr).map(ParsedIp::V4)
}

/// Resolve the effective client IP from socket peer IP and optional `X-Forwarded-For` header.
///
/// Security invariant:
/// - If `peer_ip` is a valid IP and is NOT in `trusted_proxies` (and `trust_forwarded_headers` is
///   `false`), `X-Forwarded-For` is ignored so an attacker cannot spoof away an IP block.
/// - If `peer_ip` IS in `trusted_proxies`, walks `X-Forwarded-For` right-to-left skipping trusted
///   proxies and returns the right-most untrusted client IP.
/// - If `trust_forwarded_headers` is `true` (with no `trusted_proxies`) or `peer_ip` is missing /
///   non-IP (e.g. test harness `"testclient"`), resolves from `X-Forwarded-For` when present.
pub fn resolve_client_ip(
    peer_ip: Option<&str>,
    forwarded_for: Option<&str>,
    trusted_proxies: &[IpCidr],
    trust_forwarded_headers: bool,
) -> Option<ParsedIp> {
    let parsed_peer = peer_ip.and_then(parse_client_ip);

    let peer_is_trusted =
        parsed_peer.is_some_and(|ip| trusted_proxies.iter().any(|cidr| cidr.contains(ip)));

    let should_use_xff = match parsed_peer {
        None => forwarded_for.is_some(),
        Some(_) => peer_is_trusted || trust_forwarded_headers,
    };

    if should_use_xff {
        if let Some(xff) = forwarded_for {
            let chain: Vec<ParsedIp> = xff
                .split(',')
                .filter_map(|part| parse_client_ip(part.trim()))
                .collect();
            if !chain.is_empty() {
                if !trusted_proxies.is_empty() {
                    for &hop in chain.iter().rev() {
                        if !trusted_proxies.iter().any(|cidr| cidr.contains(hop)) {
                            return Some(hop);
                        }
                    }
                    return chain.first().copied();
                }
                return chain.first().copied();
            }
        }
    }

    parsed_peer
}

fn normalize_ip(ip: ParsedIp) -> ParsedIp {
    match ip {
        ParsedIp::V6(segs) if segs[0..6] == [0, 0, 0, 0, 0, 0xffff] => ParsedIp::V4([
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ]),
        other => other,
    }
}

fn parse_strict_ipv4(raw: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in raw.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Reject leading zeros (octal ambiguity) except exact "0".
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let val = part.parse::<u16>().ok()?;
        if val > 255 {
            return None;
        }
        octets[count] = val as u8;
        count += 1;
    }
    if count == 4 {
        Some(octets)
    } else {
        None
    }
}

fn parse_prefix(raw: &str, max_bits: u32, original: &str) -> Result<u32, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid CIDR prefix in '{original}'"));
    }
    let val = raw
        .parse::<u32>()
        .map_err(|_| format!("invalid CIDR prefix in '{original}'"))?;
    if val > max_bits {
        return Err(format!(
            "CIDR prefix /{val} exceeds max /{max_bits} in '{original}'"
        ));
    }
    Ok(val)
}

fn v4_mask(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    }
}

fn v6_mask(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    }
}

fn ipv6_to_u128(segs: [u16; 8]) -> u128 {
    let mut acc = 0u128;
    for seg in segs {
        acc = (acc << 16) | u128::from(seg);
    }
    acc
}
