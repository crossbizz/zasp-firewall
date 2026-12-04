//! Input-correlated SSRF detector with RFC IPv4/IPv6 classification and connect-time IP checks.
//!
//! Pure Rust (zero network I/O, zero OS resolver calls). Blocks when:
//! 1. The target uses a dangerous non-HTTP(S) scheme (`file://`, `gopher://`, `dict://`,
//!    `ftp://`, `ldap://`, etc.), OR targets a private/internal/loopback/link-local/metadata
//!    host or resolved IP address (including DNS rebinding and HTTP redirects), AND
//! 2. The target authority/host/scheme (or redirect chain) is correlated with a captured user input.

use crate::input::{InputEntry, InputSet};
use crate::ip_classify::{is_blocked_hostname, is_blocked_ip, parse_ip, ParsedIp};
use crate::matcher::candidate_variants;
use crate::verdict::InputMatchRef;

/// Rule identifier for server-side request forgery.
pub const RULE_SSRF: &str = "ssrf";

/// Parsed components of an outbound URL or `host:port` target.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTarget<'a> {
    scheme: Option<&'a str>,
    authority: &'a str,
    host: &'a str,
    path_and_query: &'a str,
}

/// Analyze an outbound URL/host and optional connect-time resolved IPs against `inputs`.
pub fn detect_ssrf(
    inputs: &InputSet,
    dialect: Option<&str>,
    payload: &str,
    resolved_ips: Option<&[String]>,
) -> Option<InputMatchRef> {
    if inputs.is_empty() || payload.is_empty() {
        return None;
    }

    let target = parse_target(payload.trim());
    let parsed_ips: Vec<ParsedIp> = resolved_ips
        .unwrap_or(&[])
        .iter()
        .filter_map(|raw| parse_ip(raw))
        .collect();

    // 1. Check whether the destination itself is dangerous or private/internal.
    let scheme_dangerous = target.scheme.is_some_and(is_dangerous_scheme);
    let host_blocked = is_blocked_hostname(target.host);
    let resolved_ip_blocked = parsed_ips.iter().copied().any(is_blocked_ip);

    if !scheme_dangerous && !host_blocked && !resolved_ip_blocked {
        return None;
    }

    let is_http_target = is_http_context(dialect, target.scheme);

    // 2. Correlate destination with captured user inputs.
    for entry in inputs.entries() {
        if input_controls_target(entry, &target, &parsed_ips, is_http_target) {
            return Some(InputMatchRef {
                source: entry.source,
                path: entry.path.clone(),
            });
        }
    }

    None
}

fn input_controls_target(
    entry: &InputEntry,
    target: &ParsedTarget<'_>,
    resolved_ips: &[ParsedIp],
    is_http_target: bool,
) -> bool {
    let target_host_lower = strip_brackets(target.host).to_ascii_lowercase();
    let target_auth_lower = target.authority.to_ascii_lowercase();
    let target_path_lower = target.path_and_query.to_ascii_lowercase();
    let target_host_ip = parse_ip(target.host);

    for variant in candidate_variants(&entry.value) {
        let trimmed = variant.trim();
        if trimmed.len() < 3 {
            continue;
        }
        let v_lower = trimmed.to_ascii_lowercase();

        // Direct scheme/authority/host match against target.
        if !target_host_lower.is_empty() {
            if v_lower == target_host_lower {
                return true;
            }
            if let Some(input_target) = parse_input_url_or_authority(trimmed) {
                let input_host = strip_brackets(input_target.host).to_ascii_lowercase();
                if !input_host.is_empty() && input_host == target_host_lower {
                    return true;
                }
                // Match obfuscated IP in user input against parsed target host or resolved IP
                // (e.g., `http://2130706433/admin` -> `127.0.0.1`).
                if let Some(input_ip) = parse_ip(input_target.host) {
                    if target_host_ip == Some(input_ip) || resolved_ips.contains(&input_ip) {
                        return true;
                    }
                }
            }
            // User input is a bare IP literal matching target host or resolved IP.
            if let Some(input_ip) = parse_ip(trimmed) {
                if target_host_ip == Some(input_ip) || resolved_ips.contains(&input_ip) {
                    return true;
                }
            }
            // User input contains `target_host` inside authority (e.g. `127.0.0.1:6379` in `tcp://127.0.0.1:6379`).
            if !target_auth_lower.is_empty() && target_auth_lower.contains(&v_lower) {
                return true;
            }
        }

        // Dangerous scheme supplied by user (e.g. `file:///etc/passwd` where host is empty).
        if target.scheme.is_some_and(is_dangerous_scheme) {
            if let Some(scheme) = target.scheme {
                let prefix = format!("{}:", scheme.to_ascii_lowercase());
                if v_lower.starts_with(&prefix) {
                    return true;
                }
            }
        }

        // HTTP open-redirect correlation: user supplied a full URL (e.g. `http://public.attacker.example/redirect`)
        // that does NOT merely appear inside the target's query/path (avoiding FP on
        // `http://10.0.1.5/audit?ref=http://...`), and the HTTP client followed it to a private IP.
        if is_http_target
            && looks_like_url(trimmed)
            && (target_path_lower.is_empty() || !target_path_lower.contains(&v_lower))
        {
            return true;
        }
    }

    false
}

fn is_http_context(dialect: Option<&str>, scheme: Option<&str>) -> bool {
    if matches!(
        scheme.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("http" | "https")
    ) {
        return true;
    }
    matches!(
        dialect.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("http" | "https" | "fetch" | "urllib" | "httpx")
    )
}

fn is_dangerous_scheme(scheme: &str) -> bool {
    !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss" | "tcp" | "udp" | "dns" | "socket"
    )
}

fn looks_like_url(raw: &str) -> bool {
    let Some(idx) = raw.find("://") else {
        return false;
    };
    let scheme = &raw[..idx];
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn parse_input_url_or_authority(raw: &str) -> Option<ParsedTarget<'_>> {
    if looks_like_url(raw) || raw.contains(':') {
        return Some(parse_target(raw));
    }
    if raw.contains('/') {
        let head = raw.split('/').next().unwrap_or("");
        if head.contains('.') {
            return Some(parse_target(raw));
        }
    }
    None
}

fn parse_target(raw: &str) -> ParsedTarget<'_> {
    let (scheme, after_scheme) = if let Some(idx) = raw.find("://") {
        let candidate = &raw[..idx];
        let valid_scheme = !candidate.is_empty()
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme {
            (Some(candidate), &raw[idx + 3..])
        } else {
            (None, raw)
        }
    } else if let Some(rest) = raw
        .strip_prefix("file:")
        .or_else(|| raw.strip_prefix("FILE:"))
    {
        (Some("file"), rest)
    } else {
        (None, raw)
    };

    // Split authority from path/query/fragment.
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let path_and_query = &after_scheme[auth_end..];

    // Strip userinfo (`user:pass@host` -> take after the LAST `@` to defeat `@` confusion).
    let host_port = match authority.rfind('@') {
        Some(at_idx) => &authority[at_idx + 1..],
        None => authority,
    };

    let host = extract_host_from_host_port(host_port);

    ParsedTarget {
        scheme,
        authority,
        host,
        path_and_query,
    }
}

fn extract_host_from_host_port(host_port: &str) -> &str {
    if host_port.starts_with('[') {
        if let Some(close) = host_port.find(']') {
            return &host_port[..=close];
        }
        return host_port;
    }
    // Single colon indicates `host:port`; multiple colons indicate bare IPv6 without brackets.
    if let Some(first_colon) = host_port.find(':') {
        if host_port[first_colon + 1..].contains(':') {
            return host_port;
        }
        return &host_port[..first_colon];
    }
    host_port
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}
