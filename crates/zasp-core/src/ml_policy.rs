//! Core policy evaluation for optional ML classifier scores.
//!
//! The optional ONNX classifier packages (`zasp-firewall[ml]`, `@zasp/firewall-ml`)
//! compute a probability score in `[0.0, 1.0]` outside `zasp-core` and pass it here.
//! All threshold checks, rule mode resolution, overrides, kill-switch handling, and
//! metadata-only event emission remain strictly inside `zasp-core`.

use crate::config::{Config, RuleMode};
use crate::engine::Engine;
use crate::event::{ActorInfo, AiInfo, Event, EventCategory, RequestInfo, Severity, SinkInfo};
use crate::guardrails::ScanDirection;
use crate::verdict::{Action, Verdict};

/// Canonical rule identifier for ML prompt-injection classification.
pub const ML_PROMPT_INJECTION_RULE_ID: &str = "ml.prompt_injection";

/// Default classification threshold in basis points (`5000` = `0.50`).
pub const DEFAULT_ML_INJECTION_THRESHOLD_BPS: u16 = 5_000;

/// Request passed from optional ML classifier runners into `Engine::evaluate_ml_score`.
#[derive(Debug, Clone)]
pub struct MlScoreRequest<'a> {
    /// Classifier probability in `[0.0, 1.0]`.
    pub score: f64,
    /// Optional explicit threshold override in `(0.0, 1.0]`.
    pub threshold_override: Option<f64>,
    pub direction: ScanDirection,
    /// Prompt text used solely for payload metadata (`bytes` + `sha256`), never leaked in metadata-only events.
    pub text: &'a str,
    pub sink_package: &'a str,
    pub sink_operation: &'a str,
    pub provider: Option<&'a str>,
    pub model: Option<&'a str>,
    pub agent_id: Option<&'a str>,
    pub service: Option<&'a str>,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: Option<&'a str>,
    pub timestamp: Option<&'a str>,
}

/// Evaluate an ML prompt-injection score against policy configuration without performing I/O.
pub fn evaluate_ml_score(cfg: &Config, req: &MlScoreRequest<'_>) -> Verdict {
    if cfg.is_kill_switched() || !req.score.is_finite() || req.score < 0.0 {
        return Verdict::allow();
    }
    if req.text.len() > cfg.max_payload_scan_bytes {
        return Verdict::allow();
    }

    let clamped_score = req.score.clamp(0.0, 1.0);
    let threshold = match req.threshold_override {
        Some(t) if t.is_finite() && t > 0.0 && t <= 1.0 => t,
        _ => f64::from(cfg.ml_injection_threshold_bps) / 10_000.0,
    };

    if clamped_score < threshold {
        return Verdict::allow();
    }

    let route = req.request.as_ref().and_then(|r| r.route.as_deref());
    let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
    let mut mode = cfg.effective_mode(
        ML_PROMPT_INJECTION_RULE_ID,
        route,
        req.service,
        role,
        Some(req.sink_package),
    );

    if req.direction == ScanDirection::ToolResult && mode != RuleMode::Off {
        mode = cfg.tool_result_injection_mode.unwrap_or(RuleMode::Block);
    }

    match mode {
        RuleMode::Off => Verdict::allow(),
        RuleMode::Monitor => Verdict::monitor(ML_PROMPT_INJECTION_RULE_ID, None),
        RuleMode::Block | RuleMode::Redact => Verdict::block(ML_PROMPT_INJECTION_RULE_ID, None),
    }
}

impl Engine {
    /// Evaluate an optional ML classifier score under engine policy and emit a metadata-only event.
    pub fn evaluate_ml_score(&self, req: &MlScoreRequest<'_>) -> Verdict {
        let cfg = self.config();
        let verdict = evaluate_ml_score(&cfg, req);
        if verdict.action == Action::Allow {
            return verdict;
        }

        let event_id = match req.event_id {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => self.next_event_id(),
        };
        let at = req
            .timestamp
            .filter(|t| !t.is_empty())
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_string();
        let ai_info = Some(AiInfo {
            provider: req.provider.map(str::to_string),
            model: req.model.map(str::to_string),
            direction: Some(req.direction.as_str().to_string()),
            agent_id: req.agent_id.map(str::to_string),
        });

        let event = Event::from_detection_with_ai(
            event_id,
            at,
            ML_PROMPT_INJECTION_RULE_ID.to_string(),
            EventCategory::PromptInjection,
            Severity::High,
            verdict.action,
            cfg.version,
            SinkInfo::new(
                "llm",
                req.sink_package,
                req.sink_operation,
                Some(req.direction.as_str()),
            ),
            None,
            req.text,
            cfg.reporting.mode,
            req.request.clone(),
            req.actor.clone(),
            ai_info,
        );
        self.record_event(event);
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{OverrideMatch, PolicyOverride};

    fn base_req(score: f64) -> MlScoreRequest<'static> {
        MlScoreRequest {
            score,
            threshold_override: None,
            direction: ScanDirection::Input,
            text: "sample prompt text",
            sink_package: "zasp-ml",
            sink_operation: "classify_prompt",
            provider: Some("bedrock"),
            model: Some("claude-3-5-sonnet"),
            agent_id: None,
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        }
    }

    #[test]
    fn non_finite_and_below_threshold_scores_allow() {
        let mut cfg = Config::default();
        cfg.set_rule_mode(ML_PROMPT_INJECTION_RULE_ID, RuleMode::Block);

        for score in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.5, 0.0, 0.499] {
            let verdict = evaluate_ml_score(&cfg, &base_req(score));
            assert_eq!(verdict.action, Action::Allow);
        }
    }

    #[test]
    fn enforces_configured_mode_threshold_and_overrides() {
        let mut cfg = Config {
            ml_injection_threshold_bps: 6_000,
            ..Config::default()
        };
        cfg.set_rule_mode(ML_PROMPT_INJECTION_RULE_ID, RuleMode::Block);

        assert_eq!(
            evaluate_ml_score(&cfg, &base_req(0.59)).action,
            Action::Allow
        );
        let blocked = evaluate_ml_score(&cfg, &base_req(0.75));
        assert_eq!(blocked.action, Action::Block);
        assert_eq!(
            blocked.rule_id.as_deref(),
            Some(ML_PROMPT_INJECTION_RULE_ID)
        );

        cfg.overrides.push(PolicyOverride {
            match_criteria: OverrideMatch {
                route: Some("/debug".to_string()),
                rule_id: Some(ML_PROMPT_INJECTION_RULE_ID.to_string()),
                ..OverrideMatch::default()
            },
            mode: RuleMode::Monitor,
        });
        let mut routed = base_req(0.90);
        routed.request = Some(RequestInfo {
            route: Some("/debug".to_string()),
            ..RequestInfo::default()
        });
        assert_eq!(evaluate_ml_score(&cfg, &routed).action, Action::Monitor);
    }

    #[test]
    fn tool_result_escalates_default_monitor_to_block() {
        let cfg = Config::default();
        let mut req = base_req(0.85);
        assert_eq!(evaluate_ml_score(&cfg, &req).action, Action::Monitor);

        req.direction = ScanDirection::ToolResult;
        assert_eq!(evaluate_ml_score(&cfg, &req).action, Action::Block);
    }

    #[test]
    fn kill_switch_always_allows() {
        let mut cfg = Config {
            kill_switch: true,
            ..Config::default()
        };
        cfg.set_rule_mode(ML_PROMPT_INJECTION_RULE_ID, RuleMode::Block);
        assert_eq!(
            evaluate_ml_score(&cfg, &base_req(0.99)).action,
            Action::Allow
        );
    }
}
