//! Deterministic, sans-I/O, bounded-memory per-route rate limiter (WASM-safe, panic-free).
//!
//! Takes explicit `now_ms: u64` from the caller so `zasp-core` performs zero OS clock or I/O calls.

use crate::config::RuleMode;
use crate::engine::Engine;
use crate::event::{ActorInfo, Event, EventCategory, RequestInfo, Severity, SinkInfo};
use crate::ingress::cidr::{resolve_client_ip, IpCidr};
use crate::ip_classify::ParsedIp;
use crate::verdict::Action;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Rule identifier emitted on rate-limit detections.
pub const RULE_RATE_LIMIT: &str = "ingress.rate_limit";

/// Default maximum distinct `(rule, key)` buckets held in memory to prevent OOM under IP rotation.
pub const DEFAULT_MAX_RATE_LIMIT_BUCKETS: usize = 10_000;

/// Maximum allowed rate-limit window duration in seconds (24 hours).
pub const MAX_RATE_LIMIT_WINDOW_SECS: u64 = 86_400;

/// Dimension by which requests are bucketed for a rate-limit rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKey {
    #[default]
    Ip,
    User,
    IpOrUser,
}

impl RateLimitKey {
    /// Parse `"ip"`, `"user"`, or `"ip_or_user"` case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ip" => Some(Self::Ip),
            "user" => Some(Self::User),
            "ip_or_user" => Some(Self::IpOrUser),
            _ => None,
        }
    }
}

/// Single `[[rate_limits]]` rule inside `Config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitRule {
    pub route: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub key: RateLimitKey,
    pub max_requests: u32,
    pub window_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RuleMode>,
}

impl RateLimitRule {
    /// Strictly validate rule fields before accepting a config swap.
    pub fn validate(&self) -> Result<(), String> {
        if self.route.trim().is_empty() {
            return Err("rate_limits.route must be non-empty".to_string());
        }
        if self.max_requests == 0 {
            return Err("rate_limits.max_requests must be >= 1".to_string());
        }
        if self.window_secs == 0 || self.window_secs > MAX_RATE_LIMIT_WINDOW_SECS {
            return Err(format!(
                "rate_limits.window_secs must be in 1..={MAX_RATE_LIMIT_WINDOW_SECS}"
            ));
        }
        if matches!(self.mode, Some(RuleMode::Redact)) {
            return Err("rate_limits.mode must be 'block', 'monitor', or 'off'".to_string());
        }
        Ok(())
    }

    /// Return `true` when `(route, method)` matches this rate-limit rule.
    pub fn matches_route_and_method(&self, route: &str, method: &str) -> bool {
        if let Some(expected_method) = &self.method {
            let em = expected_method.trim();
            if em != "*" && !em.is_empty() && !em.eq_ignore_ascii_case(method.trim()) {
                return false;
            }
        }
        route_matches_pattern(route, self.route.trim())
    }
}

/// Match an HTTP route path against an exact path, trailing `/*` prefix, or global `*`.
pub fn route_matches_pattern(route: &str, pattern: &str) -> bool {
    if pattern == "*" || pattern == "/*" {
        return true;
    }
    let clean_route = route.split('?').next().unwrap_or(route);
    if let Some(prefix) = pattern.strip_suffix("/*") {
        if clean_route == prefix {
            return true;
        }
        if let Some(rest) = clean_route.strip_prefix(prefix) {
            return rest.starts_with('/');
        }
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return clean_route.starts_with(prefix);
    }
    clean_route == pattern
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    window_start_ms: u64,
    count: u32,
    seq: u64,
}

/// Outcome of a single bucket increment-and-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketDecision {
    pub allowed: bool,
    pub count: u32,
    pub remaining: u32,
    pub retry_after_secs: u64,
}

/// Bounded-memory per-key fixed-window counter store with deterministic oldest-bucket eviction.
#[derive(Debug)]
pub struct RateLimiterState {
    buckets: HashMap<String, Bucket>,
    eviction_order: VecDeque<(u64, String)>,
    max_buckets: usize,
    seq: u64,
}

impl Default for RateLimiterState {
    fn default() -> Self {
        Self::with_max_buckets(DEFAULT_MAX_RATE_LIMIT_BUCKETS)
    }
}

impl RateLimiterState {
    /// Create a bounded rate-limiter state holding at most `max_buckets` distinct keys.
    pub fn with_max_buckets(max_buckets: usize) -> Self {
        let cap = max_buckets.max(1);
        Self {
            buckets: HashMap::with_capacity(cap.min(1_024)),
            eviction_order: VecDeque::with_capacity(cap.min(1_024)),
            max_buckets: cap,
            seq: 0,
        }
    }

    /// Clear all tracked buckets (called on policy reload when `rate_limits` rules change).
    pub fn clear(&mut self) {
        self.buckets.clear();
        self.eviction_order.clear();
    }

    /// Current number of active tracked buckets.
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Atomically evaluate and increment `key` under `(max_requests, window_ms, now_ms)`.
    pub fn check_and_increment(
        &mut self,
        key: &str,
        max_requests: u32,
        window_ms: u64,
        now_ms: u64,
    ) -> BucketDecision {
        let window_ms = window_ms.max(1_000);
        self.seq = self.seq.wrapping_add(1);
        let cur_seq = self.seq;

        if let Some(bucket) = self.buckets.get_mut(key) {
            if now_ms.saturating_sub(bucket.window_start_ms) >= window_ms {
                bucket.window_start_ms = now_ms;
                bucket.count = 0;
            }
            bucket.seq = cur_seq;
            if bucket.count < max_requests {
                bucket.count = bucket.count.saturating_add(1);
                return BucketDecision {
                    allowed: true,
                    count: bucket.count,
                    remaining: max_requests.saturating_sub(bucket.count),
                    retry_after_secs: 0,
                };
            }
            let elapsed = now_ms.saturating_sub(bucket.window_start_ms);
            let rem_ms = window_ms.saturating_sub(elapsed);
            let retry_after_secs = rem_ms.saturating_add(999) / 1_000;
            return BucketDecision {
                allowed: false,
                count: bucket.count,
                remaining: 0,
                retry_after_secs: retry_after_secs.max(1),
            };
        }

        // Evict oldest bucket(s) if at capacity so attacker IP rotation cannot OOM the process.
        while self.buckets.len() >= self.max_buckets {
            if let Some((evict_seq, evict_key)) = self.eviction_order.pop_front() {
                let matches_seq = self
                    .buckets
                    .get(&evict_key)
                    .is_some_and(|b| b.seq == evict_seq);
                if matches_seq {
                    self.buckets.remove(&evict_key);
                }
            } else if let Some(any_key) = self.buckets.keys().next().cloned() {
                self.buckets.remove(&any_key);
            } else {
                break;
            }
        }

        let owned_key = key.to_string();
        self.buckets.insert(
            owned_key.clone(),
            Bucket {
                window_start_ms: now_ms,
                count: 1,
                seq: cur_seq,
            },
        );
        self.eviction_order.push_back((cur_seq, owned_key));

        // Compact stale eviction queue entries if queue grows far beyond live map size.
        if self.eviction_order.len() > self.max_buckets.saturating_mul(4) {
            let buckets = &self.buckets;
            self.eviction_order
                .retain(|(seq, k)| buckets.get(k).is_some_and(|b| b.seq == *seq));
        }

        BucketDecision {
            allowed: true,
            count: 1,
            remaining: max_requests.saturating_sub(1),
            retry_after_secs: 0,
        }
    }
}

/// Input context for `Engine::check_rate_limit`.
#[derive(Debug, Clone)]
pub struct RateLimitCheckRequest<'a> {
    pub route: &'a str,
    pub method: &'a str,
    pub client_ip: Option<&'a str>,
    pub forwarded_for: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub now_ms: u64,
    pub user_only: bool,
    pub service: Option<&'a str>,
    pub sink_package: &'a str,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: String,
    pub timestamp: String,
}

/// Rate-limit verdict returned to language middleware (includes `retry_after_secs` for HTTP 429).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitVerdict {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u32>,
}

impl RateLimitVerdict {
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            rule_id: None,
            retry_after_secs: None,
            limit: None,
            remaining: None,
        }
    }
}

impl Engine {
    /// Fast-path helper: returns `true` only when rate-limit rules are active.
    pub fn has_rate_limits(&self) -> bool {
        let cfg = self.config();
        !cfg.is_kill_switched() && !cfg.rate_limits.is_empty()
    }

    /// Evaluate matching `[[rate_limits]]` rules atomically under `now_ms`.
    pub fn check_rate_limit(&self, req: &RateLimitCheckRequest<'_>) -> RateLimitVerdict {
        let cfg = self.config();
        if cfg.is_kill_switched() || cfg.rate_limits.is_empty() {
            return RateLimitVerdict::allow();
        }

        let trusted: Vec<IpCidr> = cfg
            .ingress
            .trusted_proxies
            .iter()
            .filter_map(|raw| IpCidr::parse_strict(raw).ok())
            .collect();
        let resolved_ip = if req.user_only {
            None
        } else {
            resolve_client_ip(
                req.client_ip,
                req.forwarded_for,
                &trusted,
                cfg.ingress.trust_forwarded_headers,
            )
            .map(format_parsed_ip)
        };

        let mut worst: Option<(Action, u64, u32)> = None;

        for (idx, rule) in cfg.rate_limits.iter().enumerate() {
            if !rule.matches_route_and_method(req.route, req.method) {
                continue;
            }
            if req.user_only && rule.key != RateLimitKey::User {
                continue;
            }

            let Some(bucket_key) =
                resolve_bucket_key(idx, rule.key, resolved_ip.as_deref(), req.user_id)
            else {
                continue;
            };

            let mode = resolve_rate_limit_mode(&cfg, rule, req);
            if mode == RuleMode::Off {
                continue;
            }

            let window_ms = rule.window_secs.saturating_mul(1_000);
            let decision = match self.rate_limiter().lock() {
                Ok(mut guard) => {
                    guard.check_and_increment(&bucket_key, rule.max_requests, window_ms, req.now_ms)
                }
                Err(poisoned) => poisoned.into_inner().check_and_increment(
                    &bucket_key,
                    rule.max_requests,
                    window_ms,
                    req.now_ms,
                ),
            };

            if !decision.allowed {
                let action = match mode {
                    RuleMode::Monitor => Action::Monitor,
                    RuleMode::Block | RuleMode::Redact => Action::Block,
                    RuleMode::Off => Action::Allow,
                };
                match worst {
                    None => worst = Some((action, decision.retry_after_secs, rule.max_requests)),
                    Some((prev_action, prev_retry, prev_lim)) => {
                        if action == Action::Block && prev_action != Action::Block {
                            worst = Some((action, decision.retry_after_secs, rule.max_requests));
                        } else if action == prev_action && decision.retry_after_secs > prev_retry {
                            worst = Some((action, decision.retry_after_secs, prev_lim));
                        }
                    }
                }
                if action == Action::Block {
                    break;
                }
            }
        }

        let Some((action, retry_after_secs, limit)) = worst else {
            return RateLimitVerdict::allow();
        };

        let event_id = if req.event_id.is_empty() {
            self.next_event_id()
        } else {
            req.event_id.clone()
        };
        let sink = SinkInfo::new("ingress", req.sink_package, "ingress.rate_limit", None);
        let event = Event::from_detection(
            event_id,
            req.timestamp.clone(),
            RULE_RATE_LIMIT.to_string(),
            EventCategory::Ingress,
            Severity::Medium,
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

        RateLimitVerdict {
            action,
            rule_id: Some(RULE_RATE_LIMIT.to_string()),
            retry_after_secs: Some(retry_after_secs),
            limit: Some(limit),
            remaining: Some(0),
        }
    }
}

fn resolve_bucket_key(
    rule_idx: usize,
    key_kind: RateLimitKey,
    resolved_ip: Option<&str>,
    user_id: Option<&str>,
) -> Option<String> {
    let clean_user = user_id.map(str::trim).filter(|u| !u.is_empty());
    match key_kind {
        RateLimitKey::Ip => resolved_ip.map(|ip| format!("{rule_idx}:ip:{ip}")),
        RateLimitKey::User => clean_user.map(|u| format!("{rule_idx}:user:{u}")),
        RateLimitKey::IpOrUser => clean_user
            .map(|u| format!("{rule_idx}:user:{u}"))
            .or_else(|| resolved_ip.map(|ip| format!("{rule_idx}:ip:{ip}"))),
    }
}

fn resolve_rate_limit_mode(
    cfg: &crate::config::Config,
    rule: &RateLimitRule,
    req: &RateLimitCheckRequest<'_>,
) -> RuleMode {
    let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
    let mut override_mode: Option<RuleMode> = None;
    for ov in &cfg.overrides {
        if ov.match_criteria.matches_with_method(
            RULE_RATE_LIMIT,
            Some(req.route),
            Some(req.method),
            req.service,
            role,
            Some(req.sink_package),
        ) {
            override_mode = Some(ov.mode);
        }
    }
    if let Some(m) = override_mode {
        return m;
    }
    if let Some(m) = rule.mode {
        return m;
    }
    if let Some(p) = cfg.rules.get(RULE_RATE_LIMIT) {
        return p.mode;
    }
    cfg.default_mode
}

fn format_parsed_ip(ip: ParsedIp) -> String {
    match ip {
        ParsedIp::V4([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
        ParsedIp::V6(segs) => format!(
            "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
            segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
        ),
    }
}
