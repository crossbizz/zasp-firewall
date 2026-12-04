//! Ingress access control policy and evaluator (blocked users, IP/CIDR ranges, and bot lists).
//!
//! Zero I/O, zero panics, WASM-safe, and zero-cost fast-path when unconfigured.

pub mod attack_wave;
mod attack_wave_engine;
pub mod cidr;
pub mod rate_limit;

use crate::config::RuleMode;
use crate::engine::Engine;
use crate::event::{ActorInfo, Event, EventCategory, RequestInfo, Severity, SinkInfo};
use crate::verdict::{Action, Verdict};
use cidr::{resolve_client_ip, IpCidr};
use serde::{Deserialize, Serialize};

/// Rule identifier for blocked client IP / CIDR range matches.
pub const RULE_BLOCKED_IP: &str = "ingress.blocked_ip";
/// Rule identifier for blocked User-Agent / scanner bot matches.
pub const RULE_BLOCKED_BOT: &str = "ingress.blocked_bot";
/// Rule identifier for blocked authenticated user IDs.
pub const RULE_BLOCKED_USER: &str = "ingress.blocked_user";

/// All ingress access-control rule IDs.
pub const ALL_INGRESS_ACCESS_RULES: &[&str] =
    &[RULE_BLOCKED_IP, RULE_BLOCKED_BOT, RULE_BLOCKED_USER];

/// Built-in scanner/attack-tool User-Agent signatures (opt-in via `block_known_scanners = true`).
pub const KNOWN_SCANNER_SIGNATURES: &[&str] = &[
    "sqlmap",
    "nikto",
    "acunetix",
    "masscan",
    "nessus",
    "nmap",
    "zgrab",
    "gobuster",
    "dirbuster",
    "wfuzz",
    "ffuf",
    "nuclei",
    "wpscan",
    "burpsuite",
    "havij",
    "openvas",
];

/// Ingress access-control policy configuration stored inside `Config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_users: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_bots: Vec<String>,
    #[serde(default)]
    pub block_known_scanners: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub trust_forwarded_headers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RuleMode>,
}

/// Optional `spec/config.v1.schema.json` `"blocked"` shape (`user_ids`, `ip_cidrs`, `bots`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyBlockedConfig {
    #[serde(default)]
    pub user_ids: Vec<String>,
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
    #[serde(default)]
    pub bots: Vec<String>,
}

impl IngressConfig {
    /// Return `true` when no ingress access-control lists are configured (fast-path skip).
    pub fn is_empty(&self) -> bool {
        self.blocked_users.is_empty()
            && self.blocked_ips.is_empty()
            && self.blocked_bots.is_empty()
            && !self.block_known_scanners
    }

    /// Merge `config.v1` `"blocked"` fields into `IngressConfig` without duplicating entries.
    pub fn merge_legacy_blocked(&mut self, legacy: &LegacyBlockedConfig) {
        for u in &legacy.user_ids {
            if !self.blocked_users.contains(u) {
                self.blocked_users.push(u.clone());
            }
        }
        for ip in &legacy.ip_cidrs {
            if !self.blocked_ips.contains(ip) {
                self.blocked_ips.push(ip.clone());
            }
        }
        for bot in &legacy.bots {
            if !self.blocked_bots.contains(bot) {
                self.blocked_bots.push(bot.clone());
            }
        }
    }

    /// Strictly validate all configured CIDRs, user IDs, and bot patterns.
    pub fn validate(&self) -> Result<(), String> {
        for user in &self.blocked_users {
            if user.trim().is_empty() {
                return Err("ingress.blocked_users entries must be non-empty".to_string());
            }
        }
        for bot in &self.blocked_bots {
            if bot.trim().is_empty() {
                return Err("ingress.blocked_bots entries must be non-empty".to_string());
            }
        }
        for ip in &self.blocked_ips {
            IpCidr::parse_strict(ip)?;
        }
        for proxy in &self.trusted_proxies {
            IpCidr::parse_strict(proxy)?;
        }
        if matches!(self.mode, Some(RuleMode::Redact)) {
            return Err("ingress.mode must be 'block', 'monitor', or 'off'".to_string());
        }
        Ok(())
    }

    fn compiled_blocked_cidrs(&self) -> Vec<IpCidr> {
        self.blocked_ips
            .iter()
            .filter_map(|raw| IpCidr::parse_strict(raw).ok())
            .collect()
    }

    fn compiled_trusted_proxies(&self) -> Vec<IpCidr> {
        self.trusted_proxies
            .iter()
            .filter_map(|raw| IpCidr::parse_strict(raw).ok())
            .collect()
    }

    fn matches_ip(&self, peer_ip: Option<&str>, forwarded_for: Option<&str>) -> bool {
        if self.blocked_ips.is_empty() {
            return false;
        }
        let trusted = self.compiled_trusted_proxies();
        let Some(client) = resolve_client_ip(
            peer_ip,
            forwarded_for,
            &trusted,
            self.trust_forwarded_headers,
        ) else {
            return false;
        };
        let blocked = self.compiled_blocked_cidrs();
        blocked.iter().any(|cidr| cidr.contains(client))
    }

    fn matches_bot(&self, user_agent: Option<&str>) -> bool {
        if self.blocked_bots.is_empty() && !self.block_known_scanners {
            return false;
        }
        let Some(ua) = user_agent else {
            return false;
        };
        let trimmed = ua.trim();
        if trimmed.is_empty() {
            return false;
        }
        let ua_lower = trimmed.to_ascii_lowercase();
        for sig in &self.blocked_bots {
            let needle = sig.trim().to_ascii_lowercase();
            if !needle.is_empty() && ua_lower.contains(&needle) {
                return true;
            }
        }
        if self.block_known_scanners {
            for sig in KNOWN_SCANNER_SIGNATURES {
                if ua_lower.contains(sig) {
                    return true;
                }
            }
        }
        false
    }

    fn matches_user(&self, user_id: Option<&str>) -> bool {
        if self.blocked_users.is_empty() {
            return false;
        }
        let Some(uid) = user_id else {
            return false;
        };
        let trimmed = uid.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.blocked_users.iter().any(|b| b.trim() == trimmed)
    }
}

/// Request metadata evaluated by `Engine::check_ingress`.
#[derive(Debug, Clone)]
pub struct IngressCheckRequest<'a> {
    pub client_ip: Option<&'a str>,
    pub forwarded_for: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub route: Option<&'a str>,
    pub method: Option<&'a str>,
    pub service: Option<&'a str>,
    pub sink_package: &'a str,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: String,
    pub timestamp: String,
}

impl Engine {
    /// Fast-path helper: returns `true` only when ingress access lists or opt-in attack-wave
    /// blocking are active. Stays `false` under default monitor-only attack-wave config.
    pub fn has_ingress_rules(&self) -> bool {
        let cfg = self.config();
        !cfg.is_kill_switched()
            && (!cfg.ingress.is_empty() || cfg.attack_wave.may_block_at_ingress(&cfg))
    }

    /// Evaluate ingress access controls (blocked IP/CIDR, blocked bot UA, blocked user ID) and
    /// opt-in active attack-wave blocks using `req.timestamp`.
    pub fn check_ingress(&self, req: &IngressCheckRequest<'_>) -> Verdict {
        let now_ms = attack_wave::parse_iso8601_utc_ms(&req.timestamp).unwrap_or(0);
        self.check_ingress_at(req, now_ms)
    }

    /// Evaluate ingress access controls and opt-in active attack-wave blocks at explicit `now_ms`.
    pub fn check_ingress_at(&self, req: &IngressCheckRequest<'_>, now_ms: u64) -> Verdict {
        let cfg = self.config();
        if cfg.is_kill_switched() {
            return Verdict::allow();
        }

        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());

        if !cfg.ingress.is_empty() {
            let matched: Option<(&'static str, &'static str, Severity)> =
                if cfg.ingress.matches_ip(req.client_ip, req.forwarded_for) {
                    Some((RULE_BLOCKED_IP, "ingress.ip", Severity::High))
                } else if cfg.ingress.matches_bot(req.user_agent) {
                    Some((RULE_BLOCKED_BOT, "ingress.bot", Severity::Medium))
                } else if cfg.ingress.matches_user(req.user_id) {
                    Some((RULE_BLOCKED_USER, "ingress.user", Severity::High))
                } else {
                    None
                };

            if let Some((rule_id, operation, severity)) = matched {
                let mode = resolve_ingress_mode(
                    &cfg,
                    rule_id,
                    req.route,
                    req.method,
                    req.service,
                    role,
                    req.sink_package,
                );
                let action = match mode {
                    RuleMode::Off => Action::Allow,
                    RuleMode::Monitor => Action::Monitor,
                    RuleMode::Block | RuleMode::Redact => Action::Block,
                };
                if action != Action::Allow {
                    let event_id = if req.event_id.is_empty() {
                        self.next_event_id()
                    } else {
                        req.event_id.clone()
                    };
                    let sink = SinkInfo::new("ingress", req.sink_package, operation, None);
                    let event = Event::from_detection(
                        event_id,
                        req.timestamp.clone(),
                        rule_id.to_string(),
                        EventCategory::Ingress,
                        severity,
                        action,
                        cfg.version,
                        sink,
                        None,
                        "",
                        cfg.reporting.mode,
                        req.request.clone(),
                        req.actor.clone(),
                    );
                    self.record_event(event);
                    if rule_id == RULE_BLOCKED_BOT {
                        let _ = self.record_attack_wave_hit(&attack_wave::AttackWaveHitRequest {
                            client_ip: req.client_ip,
                            forwarded_for: req.forwarded_for,
                            user_id: req.user_id,
                            rule_id,
                            route: req.route,
                            method: req.method,
                            now_ms,
                            service: req.service,
                            sink_package: req.sink_package,
                            request: req.request.clone(),
                            actor: req.actor.clone(),
                            event_id: String::new(),
                            timestamp: req.timestamp.clone(),
                        });
                    }
                    return Verdict {
                        action,
                        rule_id: Some(rule_id.to_string()),
                        input_source: None,
                        redacted_text: None,
                    };
                }
            }
        }

        // Opt-in attack-wave ingress blocking: suppresses duplicate wave events (only 1 event
        // was emitted when the wave triggered) while blocking requests during active cooldown.
        if self.is_blocked_by_active_wave(
            &cfg,
            req.client_ip,
            req.forwarded_for,
            req.user_id,
            req.route,
            req.method,
            req.service,
            role,
            req.sink_package,
            now_ms,
        ) {
            return Verdict::block(attack_wave::RULE_ATTACK_WAVE, None);
        }

        Verdict::allow()
    }
}

fn resolve_ingress_mode(
    cfg: &crate::config::Config,
    rule_id: &str,
    route: Option<&str>,
    method: Option<&str>,
    service: Option<&str>,
    role: Option<&str>,
    sink_package: &str,
) -> RuleMode {
    // Explicit override always takes precedence.
    let mut override_mode: Option<RuleMode> = None;
    for ov in &cfg.overrides {
        if ov.match_criteria.matches_with_method(
            rule_id,
            route,
            method,
            service,
            role,
            Some(sink_package),
        ) {
            override_mode = Some(ov.mode);
        }
    }
    if let Some(m) = override_mode {
        return m;
    }
    // Per-rule policy takes precedence over section mode.
    if let Some(rule_policy) = cfg.rules.get(rule_id) {
        return rule_policy.mode;
    }
    // `[ingress].mode` takes precedence over global default mode.
    if let Some(section_mode) = cfg.ingress.mode {
        return section_mode;
    }
    cfg.default_mode
}
