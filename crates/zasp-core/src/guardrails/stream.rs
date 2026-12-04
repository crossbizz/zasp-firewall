//! Stateful streaming guardrail scanner with UTF-8-safe trailing holdback.
//!
//! Guarantees that secrets, PII, or patterns split across arbitrary chunk or
//! byte boundaries are detected and redacted identically to a full-text scan.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::config::{Config, RuleMode};
use crate::guardrails::{
    apply_redactions, collect_raw_matches, effective_guardrail_mode, primary_match, rule_priority,
    select_non_overlapping, severity_rank, EvaluatedMatch, GuardrailMatch, ScanDirection,
    RULE_SECRET_PRIVATE_KEY,
};
use crate::verdict::Action;

/// Default trailing bytes held back until more chunks arrive or `finish()` is called.
pub const DEFAULT_HOLDBACK_BYTES: usize = 256;
/// Already-emitted trailing context retained for left-context rules (e.g. `api_key=`, `ssn:`).
const CONTEXT_PREFIX_BYTES: usize = 64;
/// Maximum extra walkback to avoid cutting inside a single continuous token (e.g. long JWT).
const MAX_TOKEN_WALKBACK_BYTES: usize = 512;
/// Maximum holdback for an unclosed `-----BEGIN ... PRIVATE KEY-----` block.
const MAX_PEM_HOLDBACK_BYTES: usize = 8192;

/// Output of a single `push_chunk`, `push_bytes`, or `finish` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunkResult {
    /// Safe-to-emit text (already redacted where applicable; empty when held back or blocked).
    pub output: String,
    /// Highest-precedence action triggered on finalized bytes in this step.
    pub action: Action,
    /// Primary triggered rule ID, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// True if at least one span was replaced with `[REDACTED:<rule id>]` in `output`.
    pub redacted: bool,
}

impl StreamChunkResult {
    fn allow(output: String) -> Self {
        Self {
            output,
            action: Action::Allow,
            rule_id: None,
            redacted: false,
        }
    }

    fn block(rule_id: Option<String>) -> Self {
        Self {
            output: String::new(),
            action: Action::Block,
            rule_id,
            redacted: false,
        }
    }
}

/// Stateful guardrail scanner for streamed model responses and chunked inputs.
#[derive(Debug, Clone)]
pub struct StreamScanner {
    config: Arc<Config>,
    direction: ScanDirection,
    holdback_bytes: usize,
    context_prefix: String,
    buffer: String,
    pending_utf8: Vec<u8>,
    blocked: bool,
    blocked_rule: Option<String>,
    detected_rules: Vec<String>,
    finished: bool,
}

impl StreamScanner {
    /// Create a streaming scanner with the default 256-byte trailing holdback.
    pub fn new(config: Arc<Config>, direction: ScanDirection) -> Self {
        Self::with_holdback(config, direction, DEFAULT_HOLDBACK_BYTES)
    }

    /// Create a streaming scanner with a custom trailing holdback window (minimum 64 bytes).
    pub fn with_holdback(
        config: Arc<Config>,
        direction: ScanDirection,
        holdback_bytes: usize,
    ) -> Self {
        Self {
            config,
            direction,
            holdback_bytes: holdback_bytes.max(64),
            context_prefix: String::new(),
            buffer: String::new(),
            pending_utf8: Vec::new(),
            blocked: false,
            blocked_rule: None,
            detected_rules: Vec::new(),
            finished: false,
        }
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    pub fn blocked_rule_id(&self) -> Option<&str> {
        self.blocked_rule.as_deref()
    }

    pub fn detected_rules(&self) -> &[String] {
        &self.detected_rules
    }

    /// Push arbitrary UTF-8 byte fragments (safely buffering incomplete multi-byte codepoints).
    pub fn push_bytes(&mut self, bytes: &[u8]) -> StreamChunkResult {
        if self.finished {
            return StreamChunkResult::allow(String::new());
        }
        if self.blocked {
            return StreamChunkResult::block(self.blocked_rule.clone());
        }
        if bytes.is_empty() {
            return StreamChunkResult::allow(String::new());
        }

        let mut combined = Vec::with_capacity(self.pending_utf8.len() + bytes.len());
        combined.extend_from_slice(&self.pending_utf8);
        combined.extend_from_slice(bytes);
        self.pending_utf8.clear();

        let mut decoded = String::with_capacity(combined.len());
        let mut idx = 0usize;
        while idx < combined.len() {
            let Some(rest) = combined.get(idx..) else {
                break;
            };
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    decoded.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if let Some(prefix_bytes) = rest.get(..valid_len) {
                        if let Ok(valid) = std::str::from_utf8(prefix_bytes) {
                            decoded.push_str(valid);
                        }
                    }
                    idx += valid_len;
                    match err.error_len() {
                        Some(bad_len) => {
                            decoded.push('\u{FFFD}');
                            idx += bad_len;
                        }
                        None => {
                            if let Some(tail) = combined.get(idx..) {
                                self.pending_utf8.extend_from_slice(tail);
                            }
                            break;
                        }
                    }
                }
            }
        }

        if decoded.is_empty() {
            StreamChunkResult::allow(String::new())
        } else {
            self.push_chunk(&decoded)
        }
    }

    /// Push a UTF-8 text chunk and emit any bytes guaranteed safe from cross-chunk matches.
    pub fn push_chunk(&mut self, chunk: &str) -> StreamChunkResult {
        if self.finished {
            return StreamChunkResult::allow(String::new());
        }
        if self.blocked {
            return StreamChunkResult::block(self.blocked_rule.clone());
        }
        if !chunk.is_empty() {
            self.buffer.push_str(chunk);
        }
        if self.buffer.is_empty() {
            return StreamChunkResult::allow(String::new());
        }
        if self.config.is_kill_switched() {
            let out = std::mem::take(&mut self.buffer);
            self.push_context(&out);
            return StreamChunkResult::allow(out);
        }

        let (window, prefix_len) = self.build_window();
        let evaluated = self.evaluate_window(&window, prefix_len);

        // Immediate block for complete PEM private keys (cannot be invalidated by trailing chars).
        if let Some(pem_block) = evaluated
            .iter()
            .find(|m| m.mode == RuleMode::Block && m.matched.rule_id == RULE_SECRET_PRIVATE_KEY)
        {
            return self.trigger_block(pem_block.matched.rule_id);
        }

        if self.buffer.len() <= self.holdback_bytes {
            return StreamChunkResult::allow(String::new());
        }

        let mut target = self.compute_safe_cutoff();
        if target == 0 {
            return StreamChunkResult::allow(String::new());
        }

        // Check block matches relative to `target`.
        for m in evaluated.iter().filter(|e| e.mode == RuleMode::Block) {
            let bs = m.matched.start.saturating_sub(prefix_len);
            let be = m.matched.end.saturating_sub(prefix_len);
            if be <= target {
                let primary_rule = primary_match(&evaluated, RuleMode::Block)
                    .map_or(m.matched.rule_id, |p| p.rule_id);
                return self.trigger_block(primary_rule);
            }
            if bs < target {
                target = bs;
            }
        }

        // Resolve non-overlapping redact spans across the full window identically to full-text scan.
        let redact_candidates: Vec<GuardrailMatch> = evaluated
            .iter()
            .filter(|e| e.mode == RuleMode::Redact && e.matched.start >= prefix_len)
            .map(|e| e.matched.clone())
            .collect();
        let chosen_redacts = select_non_overlapping(redact_candidates);

        // Never cut across a selected redaction span.
        for span in &chosen_redacts {
            let bs = span.start - prefix_len;
            let be = span.end - prefix_len;
            if bs < target && be > target {
                target = bs;
            }
        }

        while target > 0 && !self.buffer.is_char_boundary(target) {
            target -= 1;
        }
        if target == 0 {
            return StreamChunkResult::allow(String::new());
        }

        self.emit_prefix(target, prefix_len, &chosen_redacts, &evaluated)
    }

    /// Flush all held-back trailing bytes at end-of-stream.
    pub fn finish(&mut self) -> StreamChunkResult {
        if self.finished {
            return StreamChunkResult::allow(String::new());
        }
        self.finished = true;
        if !self.pending_utf8.is_empty() {
            self.buffer.push('\u{FFFD}');
            self.pending_utf8.clear();
        }
        if self.blocked {
            return StreamChunkResult::block(self.blocked_rule.clone());
        }
        if self.buffer.is_empty() {
            return StreamChunkResult::allow(String::new());
        }
        if self.config.is_kill_switched() {
            let out = std::mem::take(&mut self.buffer);
            return StreamChunkResult::allow(out);
        }

        let (window, prefix_len) = self.build_window();
        let evaluated = self.evaluate_window(&window, prefix_len);

        if let Some(primary) = primary_match(&evaluated, RuleMode::Block) {
            return self.trigger_block(primary.rule_id);
        }

        let redact_candidates: Vec<GuardrailMatch> = evaluated
            .iter()
            .filter(|e| e.mode == RuleMode::Redact && e.matched.start >= prefix_len)
            .map(|e| e.matched.clone())
            .collect();
        let chosen_redacts = select_non_overlapping(redact_candidates);
        let target = self.buffer.len();
        self.emit_prefix(target, prefix_len, &chosen_redacts, &evaluated)
    }

    fn build_window(&self) -> (String, usize) {
        let prefix_len = self.context_prefix.len();
        let mut window = String::with_capacity(prefix_len + self.buffer.len());
        window.push_str(&self.context_prefix);
        window.push_str(&self.buffer);
        (window, prefix_len)
    }

    fn evaluate_window(&self, window: &str, prefix_len: usize) -> Vec<EvaluatedMatch> {
        let raw = collect_raw_matches(self.direction, window);
        let mut evaluated = Vec::with_capacity(raw.len());
        for m in raw {
            // Skip detections completely inside the already-emitted context prefix.
            if m.end <= prefix_len {
                continue;
            }
            let mode = effective_guardrail_mode(
                &self.config,
                self.direction,
                m.rule_id,
                None,
                None,
                None,
                None,
            );
            if mode != RuleMode::Off {
                evaluated.push(EvaluatedMatch { matched: m, mode });
            }
        }
        evaluated
    }

    fn compute_safe_cutoff(&self) -> usize {
        let mut target = self.buffer.len().saturating_sub(self.holdback_bytes);
        while target > 0 && !self.buffer.is_char_boundary(target) {
            target -= 1;
        }

        // Hold back from an unclosed PEM `-----BEGIN ` marker so multi-line private keys stay intact.
        if let Some(begin_pos) = self.buffer.rfind("-----BEGIN ") {
            let tail = self.buffer.get(begin_pos..).unwrap_or("");
            if !tail.contains("-----END ")
                && self.buffer.len().saturating_sub(begin_pos) < MAX_PEM_HOLDBACK_BYTES
            {
                target = target.min(begin_pos);
            }
        }

        // Walk back out of any active non-whitespace token straddling `target` (bounded).
        if target > 0 && target < self.buffer.len() {
            let bytes = self.buffer.as_bytes();
            let prev_is_ws = bytes
                .get(target - 1)
                .map_or(true, |b| b.is_ascii_whitespace());
            let next_is_ws = bytes.get(target).map_or(true, |b| b.is_ascii_whitespace());
            if !prev_is_ws && !next_is_ws {
                let floor = target.saturating_sub(MAX_TOKEN_WALKBACK_BYTES);
                let mut probe = target;
                while probe > floor {
                    if bytes
                        .get(probe - 1)
                        .is_some_and(|b| b.is_ascii_whitespace())
                    {
                        break;
                    }
                    probe -= 1;
                }
                while probe > 0 && !self.buffer.is_char_boundary(probe) {
                    probe -= 1;
                }
                // Only snap back if we found an actual whitespace break within the bound.
                if probe > floor || (probe == 0 && target <= MAX_TOKEN_WALKBACK_BYTES) {
                    target = probe;
                }
            }
        }
        target
    }

    fn emit_prefix(
        &mut self,
        target: usize,
        prefix_len: usize,
        chosen_redacts: &[GuardrailMatch],
        evaluated: &[EvaluatedMatch],
    ) -> StreamChunkResult {
        let mut shifted_redacts: Vec<GuardrailMatch> = Vec::new();
        for span in chosen_redacts {
            let bs = span.start - prefix_len;
            let be = span.end - prefix_len;
            if be <= target {
                shifted_redacts.push(GuardrailMatch {
                    rule_id: span.rule_id,
                    start: bs,
                    end: be,
                    category: span.category,
                    severity: span.severity,
                });
            }
        }

        let (emitted, redacted, primary_rule, action, rules_to_record) =
            if !shifted_redacts.is_empty() {
                let raw_slice = self.buffer.get(..target).unwrap_or("");
                let out = apply_redactions(raw_slice, &shifted_redacts);
                let primary = shifted_redacts.iter().min_by(|a, b| {
                    severity_rank(a.severity)
                        .cmp(&severity_rank(b.severity))
                        .then_with(|| a.start.cmp(&b.start))
                        .then_with(|| rule_priority(a.rule_id).cmp(&rule_priority(b.rule_id)))
                });
                let rules: Vec<&'static str> = shifted_redacts.iter().map(|s| s.rule_id).collect();
                (
                    out,
                    true,
                    primary.map(|p| p.rule_id.to_string()),
                    Action::Redact,
                    rules,
                )
            } else {
                let monitor = evaluated
                    .iter()
                    .filter(|e| {
                        e.mode == RuleMode::Monitor
                            && e.matched.end.saturating_sub(prefix_len) <= target
                    })
                    .map(|e| &e.matched)
                    .min_by(|a, b| {
                        severity_rank(a.severity)
                            .cmp(&severity_rank(b.severity))
                            .then_with(|| a.start.cmp(&b.start))
                            .then_with(|| rule_priority(a.rule_id).cmp(&rule_priority(b.rule_id)))
                    });
                let (act, rule, rules) = match monitor {
                    Some(m) => (
                        Action::Monitor,
                        Some(m.rule_id.to_string()),
                        vec![m.rule_id],
                    ),
                    None => (Action::Allow, None, Vec::new()),
                };
                let raw_copy = self.buffer.get(..target).unwrap_or("").to_string();
                (raw_copy, false, rule, act, rules)
            };

        for r in rules_to_record {
            self.record_rule(r);
        }

        self.push_context(&emitted);
        let _ = self.buffer.drain(..target);

        StreamChunkResult {
            output: emitted,
            action,
            rule_id: primary_rule,
            redacted,
        }
    }

    fn trigger_block(&mut self, rule_id: &str) -> StreamChunkResult {
        self.blocked = true;
        self.blocked_rule = Some(rule_id.to_string());
        self.record_rule(rule_id);
        self.buffer.clear();
        StreamChunkResult::block(Some(rule_id.to_string()))
    }

    fn record_rule(&mut self, rule_id: &str) {
        if !self.detected_rules.iter().any(|r| r == rule_id) {
            self.detected_rules.push(rule_id.to_string());
        }
    }

    fn push_context(&mut self, emitted: &str) {
        if emitted.is_empty() {
            return;
        }
        self.context_prefix.push_str(emitted);
        if self.context_prefix.len() > CONTEXT_PREFIX_BYTES {
            let mut cut = self.context_prefix.len() - CONTEXT_PREFIX_BYTES;
            while cut < self.context_prefix.len() && !self.context_prefix.is_char_boundary(cut) {
                cut += 1;
            }
            let _ = self.context_prefix.drain(..cut);
        }
    }
}
