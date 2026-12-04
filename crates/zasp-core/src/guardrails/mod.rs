//! AI guardrail detection and deterministic `[REDACTED:<rule id>]` redaction.
//!
//! Implements all 11 canonical Zasp guardrail rules in pure linear-time Rust
//! with zero I/O, zero `unsafe`, and zero panics.

pub mod indirect;
pub mod injection;
mod injection_patterns;
pub mod pii;
mod pii_contact;
pub mod secrets;
mod secrets_api;
pub mod stream;
mod stream_framing;

pub use stream::{StreamChunkResult, StreamScanner};

use crate::config::{Config, RuleMode};
use crate::event::{ActorInfo, EventCategory, RequestInfo, Severity};
use crate::verdict::{Action, Verdict};
use serde::{Deserialize, Serialize};

pub const RULE_INJECTION_INSTRUCTION_OVERRIDE: &str = "injection.instruction_override";
pub const RULE_INJECTION_ROLE_SWITCH: &str = "injection.role_switch";
pub const RULE_INJECTION_PROMPT_EXTRACTION: &str = "injection.prompt_extraction";
pub const RULE_INJECTION_JAILBREAK: &str = "injection.jailbreak";

pub const RULE_PII_US_SSN: &str = "pii.us_ssn";
pub const RULE_PII_CREDIT_CARD: &str = "pii.credit_card";
pub const RULE_PII_EMAIL: &str = "pii.email";
pub const RULE_PII_PHONE: &str = "pii.phone";

pub const RULE_SECRET_PRIVATE_KEY: &str = "secret.private_key";
pub const RULE_SECRET_AWS_ACCESS_KEY: &str = "secret.aws_access_key";
pub const RULE_SECRET_GENERIC_API_KEY: &str = "secret.generic_api_key";

/// All 11 canonical Zasp guardrail rule identifiers.
pub const ALL_GUARDRAIL_RULES: [&str; 11] = [
    RULE_INJECTION_INSTRUCTION_OVERRIDE,
    RULE_INJECTION_ROLE_SWITCH,
    RULE_INJECTION_PROMPT_EXTRACTION,
    RULE_INJECTION_JAILBREAK,
    RULE_PII_US_SSN,
    RULE_PII_CREDIT_CARD,
    RULE_PII_EMAIL,
    RULE_PII_PHONE,
    RULE_SECRET_PRIVATE_KEY,
    RULE_SECRET_AWS_ACCESS_KEY,
    RULE_SECRET_GENERIC_API_KEY,
];

/// Direction of text crossing an LLM boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanDirection {
    #[default]
    Input,
    Output,
    ToolResult,
}

impl ScanDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
            Self::ToolResult => "tool_result",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "output" | "response" => Self::Output,
            "tool_result" | "tool" | "retrieved" | "rag" => Self::ToolResult,
            _ => Self::Input,
        }
    }
}

/// Contextual text scan request passed into `Engine::scan_text`.
#[derive(Debug, Clone)]
pub struct ScanTextRequest<'a> {
    pub direction: ScanDirection,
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

/// A single raw detector match span inside the scanned UTF-8 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailMatch {
    pub rule_id: &'static str,
    pub category: EventCategory,
    pub severity: Severity,
    pub start: usize,
    pub end: usize,
}

/// Resolved match paired with its effective policy mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedMatch {
    pub matched: GuardrailMatch,
    pub mode: RuleMode,
}

/// Outcome of scanning text against all active guardrail rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailScanOutcome {
    pub verdict: Verdict,
    pub category: Option<EventCategory>,
    pub severity: Option<Severity>,
    pub matches: Vec<EvaluatedMatch>,
}

/// Return the built-in default enforcement mode for a canonical guardrail rule.
pub fn default_guardrail_mode(rule_id: &str) -> Option<RuleMode> {
    match rule_id {
        RULE_INJECTION_INSTRUCTION_OVERRIDE
        | RULE_INJECTION_ROLE_SWITCH
        | RULE_INJECTION_PROMPT_EXTRACTION
        | RULE_INJECTION_JAILBREAK => Some(RuleMode::Monitor),
        RULE_PII_US_SSN | RULE_PII_CREDIT_CARD | RULE_PII_EMAIL | RULE_PII_PHONE => {
            Some(RuleMode::Redact)
        }
        RULE_SECRET_PRIVATE_KEY | RULE_SECRET_AWS_ACCESS_KEY => Some(RuleMode::Block),
        RULE_SECRET_GENERIC_API_KEY => Some(RuleMode::Redact),
        _ => None,
    }
}

/// Return whether `rule_id` belongs to the `injection.*` prompt-injection family.
pub fn is_injection_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        RULE_INJECTION_INSTRUCTION_OVERRIDE
            | RULE_INJECTION_ROLE_SWITCH
            | RULE_INJECTION_PROMPT_EXTRACTION
            | RULE_INJECTION_JAILBREAK
    )
}

pub(crate) fn severity_rank(sev: Severity) -> u8 {
    match sev {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

pub(crate) fn rule_priority(rule_id: &str) -> u8 {
    match rule_id {
        RULE_SECRET_PRIVATE_KEY => 0,
        RULE_SECRET_AWS_ACCESS_KEY => 1,
        RULE_SECRET_GENERIC_API_KEY => 2,
        RULE_PII_CREDIT_CARD => 3,
        RULE_PII_US_SSN => 4,
        RULE_PII_EMAIL => 5,
        RULE_PII_PHONE => 6,
        RULE_INJECTION_INSTRUCTION_OVERRIDE => 7,
        RULE_INJECTION_PROMPT_EXTRACTION => 8,
        RULE_INJECTION_JAILBREAK => 9,
        RULE_INJECTION_ROLE_SWITCH => 10,
        _ => 20,
    }
}

/// Find byte spans of existing `[REDACTED:<rule_id>]` tokens so redaction is idempotent.
pub fn find_existing_redacted_spans(text: &str) -> Vec<(usize, usize)> {
    const PREFIX: &str = "[REDACTED:";
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = text.get(cursor..).and_then(|s| s.find(PREFIX)) {
        let start = cursor + rel;
        let mut j = start + PREFIX.len();
        let mut closed = false;
        while j < bytes.len() && j - (start + PREFIX.len()) <= 64 {
            let b = bytes[j];
            if b == b']' {
                if j > start + PREFIX.len() {
                    spans.push((start, j + 1));
                    cursor = j + 1;
                } else {
                    cursor = start + PREFIX.len();
                }
                closed = true;
                break;
            }
            if !(b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') {
                break;
            }
            j += 1;
        }
        if !closed {
            cursor = start + PREFIX.len();
        }
    }
    spans
}

fn overlaps_any(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| start < e && end > s)
}

/// Resolve the effective mode for a guardrail rule, accounting for `ToolResult` indirect injection.
pub fn effective_guardrail_mode(
    cfg: &Config,
    direction: ScanDirection,
    rule_id: &str,
    route: Option<&str>,
    service: Option<&str>,
    role: Option<&str>,
    sink_package: Option<&str>,
) -> RuleMode {
    let base = cfg.effective_mode(rule_id, route, service, role, sink_package);
    if direction == ScanDirection::ToolResult && is_injection_rule(rule_id) {
        if base == RuleMode::Off {
            return RuleMode::Off;
        }
        if let Some(explicit) = cfg.tool_result_injection_mode {
            return explicit;
        }
        // In active enforcement mode (not global monitor), indirect injection inside untrusted
        // tool results / retrieved content escalates from default monitor to block.
        if base == RuleMode::Monitor && cfg.default_mode != RuleMode::Monitor {
            return RuleMode::Block;
        }
    }
    base
}

/// Collect raw matches from all applicable guardrail detectors (before policy resolution).
pub fn collect_raw_matches(direction: ScanDirection, text: &str) -> Vec<GuardrailMatch> {
    collect_raw_matches_and_untrusted(direction, text).0
}

fn collect_raw_matches_and_untrusted(
    direction: ScanDirection,
    text: &str,
) -> (Vec<GuardrailMatch>, Vec<(usize, usize)>) {
    if text.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let redacted_spans = find_existing_redacted_spans(text);
    let lower = text.to_ascii_lowercase();
    let mut matches = Vec::new();
    let mut untrusted_spans = Vec::new();

    secrets::scan_secrets_with_lower(text, &lower, &mut matches);
    pii::scan_pii(text, &mut matches);

    if direction != ScanDirection::Output {
        injection::scan_injection_with_lower(&lower, &mut matches);
        if direction == ScanDirection::ToolResult {
            indirect::scan_indirect_tool_injection_with_lower(&lower, &mut matches);
        } else {
            untrusted_spans = indirect::find_untrusted_context_spans_with_lower(text, &lower);
            for &(us, ue) in &untrusted_spans {
                if let Some(seg_lower) = lower.get(us..ue) {
                    indirect::scan_indirect_lower_with_offset(seg_lower, us, &mut matches);
                }
            }
        }
    }

    matches.retain(|m| {
        m.start < m.end
            && m.end <= text.len()
            && text.is_char_boundary(m.start)
            && text.is_char_boundary(m.end)
            && !overlaps_any(m.start, m.end, &redacted_spans)
    });
    (matches, untrusted_spans)
}

/// Select non-overlapping spans deterministically: earliest start, longest span, highest priority.
pub(crate) fn select_non_overlapping(mut spans: Vec<GuardrailMatch>) -> Vec<GuardrailMatch> {
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| rule_priority(a.rule_id).cmp(&rule_priority(b.rule_id)))
    });

    let mut chosen: Vec<GuardrailMatch> = Vec::with_capacity(spans.len());
    for candidate in spans {
        if let Some(prev) = chosen.last() {
            if candidate.start < prev.end {
                // Keep whichever span has strictly higher rule priority when nested/overlapping
                // at identical start; otherwise keep the earlier/longer span already selected.
                continue;
            }
        }
        chosen.push(candidate);
    }
    chosen
}

/// Apply `[REDACTED:<rule id>]` replacement for a sorted non-overlapping span list.
pub fn apply_redactions(text: &str, spans: &[GuardrailMatch]) -> String {
    let mut out = String::with_capacity(text.len() + spans.len() * 24);
    let mut cursor = 0usize;
    for span in spans {
        if span.start >= cursor && span.end <= text.len() {
            if let Some(prefix) = text.get(cursor..span.start) {
                out.push_str(prefix);
            }
            out.push_str("[REDACTED:");
            out.push_str(span.rule_id);
            out.push(']');
            cursor = span.end;
        }
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}

pub(crate) fn primary_match(
    matches: &[EvaluatedMatch],
    target_mode: RuleMode,
) -> Option<&GuardrailMatch> {
    matches
        .iter()
        .filter(|m| m.mode == target_mode)
        .map(|m| &m.matched)
        .min_by(|a, b| {
            severity_rank(a.severity)
                .cmp(&severity_rank(b.severity))
                .then_with(|| a.start.cmp(&b.start))
                .then_with(|| rule_priority(a.rule_id).cmp(&rule_priority(b.rule_id)))
        })
}

/// Evaluate `text` against all 11 Zasp guardrail rules under the active policy configuration.
pub fn scan_guardrails(
    cfg: &Config,
    direction: ScanDirection,
    text: &str,
    route: Option<&str>,
    service: Option<&str>,
    role: Option<&str>,
    sink_package: Option<&str>,
) -> GuardrailScanOutcome {
    if cfg.is_kill_switched() || text.is_empty() {
        return GuardrailScanOutcome {
            verdict: Verdict::allow(),
            category: None,
            severity: None,
            matches: Vec::new(),
        };
    }

    let (raw, untrusted_spans) = collect_raw_matches_and_untrusted(direction, text);
    let mut evaluated: Vec<EvaluatedMatch> = Vec::with_capacity(raw.len());
    for m in raw {
        let effective_dir = if direction == ScanDirection::Input
            && is_injection_rule(m.rule_id)
            && indirect::span_inside_any(m.start, m.end, &untrusted_spans)
        {
            ScanDirection::ToolResult
        } else {
            direction
        };
        let mode = effective_guardrail_mode(
            cfg,
            effective_dir,
            m.rule_id,
            route,
            service,
            role,
            sink_package,
        );
        if mode != RuleMode::Off {
            evaluated.push(EvaluatedMatch { matched: m, mode });
        }
    }

    if evaluated.is_empty() {
        return GuardrailScanOutcome {
            verdict: Verdict::allow(),
            category: None,
            severity: None,
            matches: evaluated,
        };
    }

    // Precedence: Block > Redact > Monitor.
    if let Some(primary) = primary_match(&evaluated, RuleMode::Block) {
        return GuardrailScanOutcome {
            verdict: Verdict::block(primary.rule_id, None),
            category: Some(primary.category),
            severity: Some(primary.severity),
            matches: evaluated,
        };
    }

    let redact_candidates: Vec<GuardrailMatch> = evaluated
        .iter()
        .filter(|e| e.mode == RuleMode::Redact)
        .map(|e| e.matched.clone())
        .collect();
    if !redact_candidates.is_empty() {
        let chosen = select_non_overlapping(redact_candidates);
        let primary = chosen.iter().min_by(|a, b| {
            severity_rank(a.severity)
                .cmp(&severity_rank(b.severity))
                .then_with(|| a.start.cmp(&b.start))
                .then_with(|| rule_priority(a.rule_id).cmp(&rule_priority(b.rule_id)))
        });
        let redacted = apply_redactions(text, &chosen);
        let (rule_id, category, severity) = match primary {
            Some(p) => (p.rule_id, Some(p.category), Some(p.severity)),
            None => (
                RULE_PII_US_SSN,
                Some(EventCategory::SensitiveData),
                Some(Severity::High),
            ),
        };
        return GuardrailScanOutcome {
            verdict: Verdict::redact(rule_id, redacted),
            category,
            severity,
            matches: evaluated,
        };
    }

    if let Some(primary) = primary_match(&evaluated, RuleMode::Monitor) {
        return GuardrailScanOutcome {
            verdict: Verdict {
                action: Action::Monitor,
                rule_id: Some(primary.rule_id.to_string()),
                redacted_text: None,
                input_source: None,
            },
            category: Some(primary.category),
            severity: Some(primary.severity),
            matches: evaluated,
        };
    }

    GuardrailScanOutcome {
        verdict: Verdict::allow(),
        category: None,
        severity: None,
        matches: evaluated,
    }
}
