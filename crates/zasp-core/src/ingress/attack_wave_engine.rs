//! Engine integration and UTC timestamp parsing for attack-wave correlation.
//!
//! No I/O, no OS clock calls, no threads, no `unwrap`/`expect`/`panic!`/`unsafe`.

use crate::config::{Config, RuleMode};
use crate::engine::Engine;
use crate::event::{ActorInfo, Event, RequestInfo, SinkInfo, WaveInfo};
use crate::ingress::attack_wave::{AttackWaveDecision, AttackWaveHitRequest, RULE_ATTACK_WAVE};
use crate::ingress::cidr::{resolve_client_ip, IpCidr};
use crate::ip_classify::ParsedIp;
use crate::verdict::Action;

impl Engine {
    /// Record an attack detection into the bounded sliding-window correlator.
    ///
    /// Emits strictly ONE `ingress.attack_wave` event when `threshold` is crossed and suppresses
    /// duplicate wave events for `cooldown_secs`.
    pub fn record_attack_wave_hit(&self, req: &AttackWaveHitRequest<'_>) -> AttackWaveDecision {
        let cfg = self.config();
        if cfg.is_kill_switched() || !cfg.attack_wave.is_active() || req.rule_id == RULE_ATTACK_WAVE
        {
            return AttackWaveDecision::inactive();
        }
        let Some(source_key) =
            resolve_source_key(&cfg, req.client_ip, req.forwarded_for, req.user_id)
        else {
            return AttackWaveDecision::inactive();
        };

        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
        let mode = resolve_attack_wave_mode(
            &cfg,
            req.route,
            req.method,
            req.service,
            role,
            req.sink_package,
        );
        if mode == RuleMode::Off {
            return AttackWaveDecision::inactive();
        }

        let outcome = match self.attack_waves().lock() {
            Ok(mut guard) => {
                guard.record_hit(&source_key, req.rule_id, &cfg.attack_wave, req.now_ms)
            }
            Err(poisoned) => poisoned.into_inner().record_hit(
                &source_key,
                req.rule_id,
                &cfg.attack_wave,
                req.now_ms,
            ),
        };

        let action = match mode {
            RuleMode::Block | RuleMode::Redact => Action::Block,
            RuleMode::Monitor => Action::Monitor,
            RuleMode::Off => Action::Allow,
        };

        if outcome.triggered {
            let event_id = if req.event_id.is_empty() {
                self.next_event_id()
            } else {
                req.event_id.clone()
            };
            let sink = SinkInfo::new("ingress", req.sink_package, RULE_ATTACK_WAVE, None);
            let wave_info = WaveInfo {
                detections: outcome.detections,
                distinct_rules: outcome.rules.len(),
                window_secs: cfg.attack_wave.window_secs,
                cooldown_secs: cfg.attack_wave.cooldown_secs,
                rules: outcome.rules,
            };
            let event = Event::from_attack_wave(
                event_id,
                req.timestamp.clone(),
                action,
                cfg.version,
                sink,
                cfg.reporting.mode,
                req.request.clone(),
                req.actor.clone(),
                wave_info,
            );
            self.record_event(event);
            return AttackWaveDecision {
                triggered: true,
                wave_active: true,
                action,
                rule_id: Some(RULE_ATTACK_WAVE.to_string()),
                detections: outcome.detections,
            };
        }

        AttackWaveDecision {
            triggered: false,
            wave_active: outcome.wave_active,
            action: if outcome.wave_active {
                action
            } else {
                Action::Allow
            },
            rule_id: if outcome.wave_active {
                Some(RULE_ATTACK_WAVE.to_string())
            } else {
                None
            },
            detections: outcome.detections,
        }
    }

    /// Internal helper called automatically on security detections in `check_request` / `scan_text`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn correlate_attack_detection(
        &self,
        cfg: &Config,
        rule_id: &str,
        sink_package: &str,
        service: Option<&str>,
        request: Option<&RequestInfo>,
        forwarded_for: Option<&str>,
        actor: Option<&ActorInfo>,
        timestamp: &str,
    ) {
        if cfg.is_kill_switched() || !cfg.attack_wave.is_active() || rule_id == RULE_ATTACK_WAVE {
            return;
        }
        let client_ip = request.and_then(|r| r.client_ip.as_deref());
        let user_id = actor.and_then(|a| a.user_id.as_deref());
        if client_ip.is_none() && user_id.is_none() {
            return;
        }
        let now_ms = parse_iso8601_utc_ms(timestamp).unwrap_or(0);
        let hit = AttackWaveHitRequest {
            client_ip,
            forwarded_for,
            user_id,
            rule_id,
            route: request.and_then(|r| r.route.as_deref()),
            method: request.and_then(|r| r.method.as_deref()),
            now_ms,
            service,
            sink_package,
            request: request.cloned(),
            actor: actor.cloned(),
            event_id: String::new(),
            timestamp: timestamp.to_string(),
        };
        let _ = self.record_attack_wave_hit(&hit);
    }

    /// Check whether an active attack wave requires blocking this ingress request at `now_ms`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn is_blocked_by_active_wave(
        &self,
        cfg: &Config,
        client_ip: Option<&str>,
        forwarded_for: Option<&str>,
        user_id: Option<&str>,
        route: Option<&str>,
        method: Option<&str>,
        service: Option<&str>,
        role: Option<&str>,
        sink_package: &str,
        now_ms: u64,
    ) -> bool {
        if !cfg.attack_wave.may_block_at_ingress(cfg) {
            return false;
        }
        let mode = resolve_attack_wave_mode(cfg, route, method, service, role, sink_package);
        if mode != RuleMode::Block {
            return false;
        }
        let Some(source_key) = resolve_source_key(cfg, client_ip, forwarded_for, user_id) else {
            return false;
        };
        match self.attack_waves().lock() {
            Ok(guard) => guard.is_wave_active(&source_key, now_ms),
            Err(poisoned) => poisoned.into_inner().is_wave_active(&source_key, now_ms),
        }
    }
}

pub(crate) fn resolve_attack_wave_mode(
    cfg: &Config,
    route: Option<&str>,
    method: Option<&str>,
    service: Option<&str>,
    role: Option<&str>,
    sink_package: &str,
) -> RuleMode {
    if !cfg.attack_wave.enabled || cfg.is_kill_switched() {
        return RuleMode::Off;
    }
    let mut override_mode: Option<RuleMode> = None;
    for ov in &cfg.overrides {
        if ov.match_criteria.matches_with_method(
            RULE_ATTACK_WAVE,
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
    if let Some(rule_policy) = cfg.rules.get(RULE_ATTACK_WAVE) {
        return rule_policy.mode;
    }
    // Never fall back to `cfg.default_mode`: attack_wave stays monitor unless opted in.
    cfg.attack_wave.mode
}

fn resolve_source_key(
    cfg: &Config,
    client_ip: Option<&str>,
    forwarded_for: Option<&str>,
    user_id: Option<&str>,
) -> Option<String> {
    let trusted: Vec<IpCidr> = cfg
        .ingress
        .trusted_proxies
        .iter()
        .filter_map(|raw| IpCidr::parse_strict(raw).ok())
        .collect();
    if let Some(ip) = resolve_client_ip(
        client_ip,
        forwarded_for,
        &trusted,
        cfg.ingress.trust_forwarded_headers,
    ) {
        return Some(format!("ip:{}", format_parsed_ip(ip)));
    }
    user_id
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| format!("user:{u}"))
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

/// Panic-free, zero-dependency parser for UTC ISO-8601 timestamps (`YYYY-MM-DDTHH:MM:SS[.fff]Z`).
pub fn parse_iso8601_utc_ms(raw: &str) -> Option<u64> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year = parse_digits(bytes.get(0..4)?)? as i64;
    let month = parse_digits(bytes.get(5..7)?)? as u32;
    let day = parse_digits(bytes.get(8..10)?)? as u32;
    let hour = parse_digits(bytes.get(11..13)?)?;
    let min = parse_digits(bytes.get(14..16)?)?;
    let sec = parse_digits(bytes.get(17..19)?)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut ms: u64 = 0;
    if bytes.get(19) == Some(&b'.') {
        let mut factor = 100_u64;
        for &b in bytes.get(20..)? {
            if b.is_ascii_digit() {
                if factor > 0 {
                    ms = ms.saturating_add(u64::from(b - b'0').saturating_mul(factor));
                    factor /= 10;
                }
            } else {
                break;
            }
        }
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    secs.checked_mul(1_000)?.checked_add(ms)
}

fn parse_digits(slice: &[u8]) -> Option<u64> {
    let mut acc = 0_u64;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

/// Howard Hinnant's civil-to-days algorithm relative to 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe as i64)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress::attack_wave::{AttackWaveConfig, AttackWaveState};

    #[test]
    fn parses_iso8601_utc_timestamps() {
        assert_eq!(parse_iso8601_utc_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc_ms("1970-01-01T00:00:01.250Z"),
            Some(1_250)
        );
        assert_eq!(
            parse_iso8601_utc_ms("2026-12-04T00:00:00Z"),
            Some(1_796_342_400_000)
        );
        assert_eq!(parse_iso8601_utc_ms("invalid"), None);
    }

    #[test]
    fn attack_wave_state_evicts_oldest_when_bounded_capacity_exceeded() {
        let mut state = AttackWaveState::with_max_sources(3);
        let cfg = AttackWaveConfig::default();
        for i in 0..20_u64 {
            let key = format!("ip:10.0.0.{i}");
            let _ = state.record_hit(&key, "sql_injection", &cfg, i * 10);
        }
        assert!(state.source_count() <= 3);
    }
}
