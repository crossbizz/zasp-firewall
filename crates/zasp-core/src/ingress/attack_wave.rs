//! Deterministic, sans-I/O, bounded-memory sliding-window attack-wave correlator.
//!
//! Ships in `monitor` mode by default (blocking shared IPs is opt-in via `[attack_wave] mode = "block"`).
//! Emits strictly ONE correlated `ingress.attack_wave` event per wave and suppresses duplicates
//! for `cooldown_secs`. Zero OS clock calls (`now_ms: u64` passed by caller), zero I/O, zero panics.

use crate::config::{Config, RuleMode};
use crate::event::{ActorInfo, RequestInfo};
use crate::verdict::Action;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub use crate::ingress::attack_wave_engine::parse_iso8601_utc_ms;

/// Rule identifier emitted on correlated attack-wave detections.
pub const RULE_ATTACK_WAVE: &str = "ingress.attack_wave";

/// Default number of detections within `window_secs` needed to declare an attack wave.
pub const DEFAULT_ATTACK_WAVE_THRESHOLD: u32 = 5;

/// Default sliding correlation window in seconds.
pub const DEFAULT_ATTACK_WAVE_WINDOW_SECS: u64 = 60;

/// Default active-wave cooldown/suppression duration in seconds.
pub const DEFAULT_ATTACK_WAVE_COOLDOWN_SECS: u64 = 300;

/// Maximum configurable window or cooldown duration in seconds (24 hours).
pub const MAX_ATTACK_WAVE_WINDOW_SECS: u64 = 86_400;

/// Maximum distinct source keys tracked in memory (prevents OOM under IP rotation).
pub const DEFAULT_MAX_ATTACK_WAVE_SOURCES: usize = 10_000;

/// Maximum distinct rule IDs attached to a single correlated wave event.
const MAX_WAVE_RULE_IDS: usize = 32;

fn default_attack_wave_enabled() -> bool {
    true
}

fn default_attack_wave_mode() -> RuleMode {
    RuleMode::Monitor
}

fn default_attack_wave_threshold() -> u32 {
    DEFAULT_ATTACK_WAVE_THRESHOLD
}

fn default_attack_wave_window_secs() -> u64 {
    DEFAULT_ATTACK_WAVE_WINDOW_SECS
}

fn default_attack_wave_cooldown_secs() -> u64 {
    DEFAULT_ATTACK_WAVE_COOLDOWN_SECS
}

/// `[attack_wave]` policy section stored inside `Config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackWaveConfig {
    #[serde(default = "default_attack_wave_enabled")]
    pub enabled: bool,
    #[serde(default = "default_attack_wave_mode")]
    pub mode: RuleMode,
    #[serde(default = "default_attack_wave_threshold")]
    pub threshold: u32,
    #[serde(default = "default_attack_wave_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_attack_wave_cooldown_secs")]
    pub cooldown_secs: u64,
}

impl Default for AttackWaveConfig {
    fn default() -> Self {
        Self {
            enabled: default_attack_wave_enabled(),
            mode: default_attack_wave_mode(),
            threshold: default_attack_wave_threshold(),
            window_secs: default_attack_wave_window_secs(),
            cooldown_secs: default_attack_wave_cooldown_secs(),
        }
    }
}

impl AttackWaveConfig {
    /// Strictly validate attack-wave configuration bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.threshold == 0 || self.threshold > 100_000 {
            return Err("attack_wave.threshold must be in 1..=100000".to_string());
        }
        if self.window_secs == 0 || self.window_secs > MAX_ATTACK_WAVE_WINDOW_SECS {
            return Err(format!(
                "attack_wave.window_secs must be in 1..={MAX_ATTACK_WAVE_WINDOW_SECS}"
            ));
        }
        if self.cooldown_secs == 0 || self.cooldown_secs > MAX_ATTACK_WAVE_WINDOW_SECS {
            return Err(format!(
                "attack_wave.cooldown_secs must be in 1..={MAX_ATTACK_WAVE_WINDOW_SECS}"
            ));
        }
        if matches!(self.mode, RuleMode::Redact) {
            return Err("attack_wave.mode must be 'monitor', 'block', or 'off'".to_string());
        }
        Ok(())
    }

    /// Return `true` when attack-wave correlation is active in monitor or block mode.
    pub fn is_active(&self) -> bool {
        self.enabled && self.mode != RuleMode::Off
    }

    /// Return `true` when opt-in ingress blocking for active waves may take effect.
    pub fn may_block_at_ingress(&self, cfg: &Config) -> bool {
        if !self.enabled || cfg.is_kill_switched() {
            return false;
        }
        if let Some(rule_policy) = cfg.rules.get(RULE_ATTACK_WAVE) {
            if rule_policy.mode == RuleMode::Block {
                return true;
            }
            if rule_policy.mode == RuleMode::Off {
                return false;
            }
        }
        if self.mode == RuleMode::Block {
            return true;
        }
        cfg.overrides.iter().any(|ov| {
            ov.mode == RuleMode::Block
                && ov.match_criteria.rule_id.as_deref() == Some(RULE_ATTACK_WAVE)
        })
    }
}

#[derive(Debug, Clone)]
struct HitSample {
    at_ms: u64,
    rule_id: String,
}

#[derive(Debug, Clone)]
struct SourceWaveState {
    hits: VecDeque<HitSample>,
    active_until_ms: Option<u64>,
    seq: u64,
}

/// Result of recording a single detection into `AttackWaveState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateHitOutcome {
    pub triggered: bool,
    pub wave_active: bool,
    pub detections: u32,
    pub rules: Vec<String>,
}

/// Bounded sliding-window correlator tracking per-source detections and active-wave cooldowns.
#[derive(Debug)]
pub struct AttackWaveState {
    sources: HashMap<String, SourceWaveState>,
    eviction_order: VecDeque<(u64, String)>,
    max_sources: usize,
    seq: u64,
}

impl Default for AttackWaveState {
    fn default() -> Self {
        Self::with_max_sources(DEFAULT_MAX_ATTACK_WAVE_SOURCES)
    }
}

impl AttackWaveState {
    /// Create a bounded attack-wave state holding at most `max_sources` distinct actors/IPs.
    pub fn with_max_sources(max_sources: usize) -> Self {
        let cap = max_sources.max(1);
        Self {
            sources: HashMap::with_capacity(cap.min(256)),
            eviction_order: VecDeque::with_capacity(cap.min(256)),
            max_sources: cap,
            seq: 0,
        }
    }

    /// Clear all tracked sliding windows and active waves (called on config reload).
    pub fn clear(&mut self) {
        self.sources.clear();
        self.eviction_order.clear();
    }

    /// Current number of tracked source keys.
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// Return `true` when `source_key` currently has an active (unexpired) wave at `now_ms`.
    pub fn is_wave_active(&self, source_key: &str, now_ms: u64) -> bool {
        self.sources
            .get(source_key)
            .and_then(|s| s.active_until_ms)
            .is_some_and(|until| now_ms < until)
    }

    /// Record a detection hit for `source_key` at `now_ms` and return whether a NEW wave started.
    pub fn record_hit(
        &mut self,
        source_key: &str,
        rule_id: &str,
        cfg: &AttackWaveConfig,
        now_ms: u64,
    ) -> StateHitOutcome {
        let window_ms = cfg.window_secs.saturating_mul(1_000).max(1_000);
        let cooldown_ms = cfg.cooldown_secs.saturating_mul(1_000).max(1_000);
        let threshold = cfg.threshold.max(1) as usize;
        self.seq = self.seq.wrapping_add(1);
        let cur_seq = self.seq;

        if !self.sources.contains_key(source_key) {
            self.evict_if_full();
            let owned = source_key.to_string();
            self.sources.insert(
                owned.clone(),
                SourceWaveState {
                    hits: VecDeque::with_capacity(threshold.min(32)),
                    active_until_ms: None,
                    seq: cur_seq,
                },
            );
            self.eviction_order.push_back((cur_seq, owned));
            if self.eviction_order.len() > self.max_sources.saturating_mul(4) {
                let sources = &self.sources;
                self.eviction_order
                    .retain(|(seq, k)| sources.get(k).is_some_and(|s| s.seq == *seq));
            }
        }

        let Some(entry) = self.sources.get_mut(source_key) else {
            return StateHitOutcome {
                triggered: false,
                wave_active: false,
                detections: 0,
                rules: Vec::new(),
            };
        };
        entry.seq = cur_seq;

        // Suppress duplicate wave emissions while inside an active wave cooldown.
        if let Some(until) = entry.active_until_ms {
            if now_ms < until {
                return StateHitOutcome {
                    triggered: false,
                    wave_active: true,
                    detections: 0,
                    rules: Vec::new(),
                };
            }
            // Cooldown expired cleanly: start a fresh sliding window.
            entry.active_until_ms = None;
            entry.hits.clear();
        }

        // Prune hits that have fallen outside the sliding window.
        while let Some(front) = entry.hits.front() {
            if now_ms.saturating_sub(front.at_ms) >= window_ms {
                let _ = entry.hits.pop_front();
            } else {
                break;
            }
        }

        entry.hits.push_back(HitSample {
            at_ms: now_ms,
            rule_id: rule_id.to_string(),
        });

        let count = entry.hits.len();
        if count >= threshold {
            let mut distinct = BTreeSet::new();
            for h in &entry.hits {
                if distinct.len() < MAX_WAVE_RULE_IDS {
                    distinct.insert(h.rule_id.clone());
                }
            }
            let rules: Vec<String> = distinct.into_iter().collect();
            entry.hits.clear();
            entry.active_until_ms = Some(now_ms.saturating_add(cooldown_ms));
            return StateHitOutcome {
                triggered: true,
                wave_active: true,
                detections: count.min(u32::MAX as usize) as u32,
                rules,
            };
        }

        StateHitOutcome {
            triggered: false,
            wave_active: false,
            detections: count.min(u32::MAX as usize) as u32,
            rules: Vec::new(),
        }
    }

    fn evict_if_full(&mut self) {
        while self.sources.len() >= self.max_sources {
            if let Some((evict_seq, evict_key)) = self.eviction_order.pop_front() {
                let matches_seq = self
                    .sources
                    .get(&evict_key)
                    .is_some_and(|s| s.seq == evict_seq);
                if matches_seq {
                    self.sources.remove(&evict_key);
                }
            } else if let Some(any_key) = self.sources.keys().next().cloned() {
                self.sources.remove(&any_key);
            } else {
                break;
            }
        }
    }
}

/// Request context passed into `Engine::record_attack_wave_hit`.
#[derive(Debug, Clone)]
pub struct AttackWaveHitRequest<'a> {
    pub client_ip: Option<&'a str>,
    pub forwarded_for: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub rule_id: &'a str,
    pub route: Option<&'a str>,
    pub method: Option<&'a str>,
    pub now_ms: u64,
    pub service: Option<&'a str>,
    pub sink_package: &'a str,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: String,
    pub timestamp: String,
}

/// Decision returned by `Engine::record_attack_wave_hit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackWaveDecision {
    pub triggered: bool,
    pub wave_active: bool,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub detections: u32,
}

impl AttackWaveDecision {
    pub fn inactive() -> Self {
        Self {
            triggered: false,
            wave_active: false,
            action: Action::Allow,
            rule_id: None,
            detections: 0,
        }
    }
}
