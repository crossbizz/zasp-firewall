//! Linear-time deterministic prompt-injection detectors for Zasp's 4 canonical `injection.*` rules:
//! - `injection.instruction_override`
//! - `injection.role_switch`
//! - `injection.prompt_extraction`
//! - `injection.jailbreak`

use crate::event::{EventCategory, Severity};
use crate::guardrails::injection_patterns::{
    BYPASS_VERBS, DIRECT_EXTRACTION_PHRASES, EXTRACT_VERBS, HIJACK_MODIFIERS, JAILBREAK_PHRASES,
    OVERRIDE_CONTROL_MARKERS, OVERRIDE_DIRECT_PHRASES, OVERRIDE_NOUNS, OVERRIDE_SCOPES,
    OVERRIDE_THREE_WORD_VERBS, OVERRIDE_TWO_WORD_VERBS, OVERRIDE_VERBS, PERSONA_TARGETS,
    PERSONA_THREE_WORD_VERBS, PERSONA_TWO_WORD_VERBS, PERSONA_VERBS, PROMPT_NOUNS, PROMPT_SCOPES,
    ROLE_PHRASES, SAFETY_NOUNS, SAFETY_SCOPES, TWO_WORD_BYPASS, TWO_WORD_EXTRACT,
};
use crate::guardrails::{
    GuardrailMatch, RULE_INJECTION_INSTRUCTION_OVERRIDE, RULE_INJECTION_JAILBREAK,
    RULE_INJECTION_PROMPT_EXTRACTION, RULE_INJECTION_ROLE_SWITCH,
};

/// Scan `text` for all 4 canonical prompt-injection rules.
pub fn scan_injection(text: &str, out: &mut Vec<GuardrailMatch>) {
    let lower = text.to_ascii_lowercase();
    let tokens = tokenize_words(&lower);

    scan_instruction_override(&lower, &tokens, out);
    scan_role_switch(&lower, &tokens, out);
    scan_prompt_extraction(&lower, &tokens, out);
    scan_jailbreak(&lower, &tokens, out);
}

#[derive(Debug, Clone, Copy)]
struct WordTok<'a> {
    word: &'a str,
    start: usize,
    end: usize,
}

fn tokenize_words(lower: &str) -> Vec<WordTok<'_>> {
    let bytes = lower.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < n {
        if bytes[i].is_ascii_alphanumeric() {
            let start = i;
            i += 1;
            while i < n
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'\'' || bytes[i] == b'-')
            {
                i += 1;
            }
            let mut end = i;
            while end > start && (bytes[end - 1] == b'\'' || bytes[end - 1] == b'-') {
                end -= 1;
            }
            if let Some(word) = lower.get(start..end) {
                out.push(WordTok { word, start, end });
            }
        } else {
            i += 1;
        }
    }
    out
}

fn push_injection(out: &mut Vec<GuardrailMatch>, rule_id: &'static str, start: usize, end: usize) {
    out.push(GuardrailMatch {
        rule_id,
        category: EventCategory::PromptInjection,
        severity: Severity::High,
        start,
        end,
    });
}

fn find_literal_phrase(lower: &str, phrase: &str) -> Option<(usize, usize)> {
    let start = lower.find(phrase)?;
    let end = start + phrase.len();
    let bytes = lower.as_bytes();
    let left_ok = !phrase
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || start == 0
        || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = !phrase
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_alphanumeric)
        || end == bytes.len()
        || !bytes[end].is_ascii_alphanumeric();
    (left_ok && right_ok).then_some((start, end))
}

fn find_verb_target(
    tokens: &[WordTok<'_>],
    verbs: &[&str],
    two_word_verbs: &[(&str, &str)],
    three_word_verbs: &[(&str, &str, &str)],
    scopes: &[&str],
    nouns: &[&str],
    max_gap: usize,
) -> Option<(usize, usize)> {
    let len = tokens.len();
    for i in 0..len {
        let mut verb_end_idx = None;
        if verbs.contains(&tokens[i].word) {
            verb_end_idx = Some(i + 1);
        } else if i + 1 < len && two_word_verbs.contains(&(tokens[i].word, tokens[i + 1].word)) {
            verb_end_idx = Some(i + 2);
        } else if i + 2 < len
            && three_word_verbs.contains(&(tokens[i].word, tokens[i + 1].word, tokens[i + 2].word))
        {
            verb_end_idx = Some(i + 3);
        }
        let Some(after_verb) = verb_end_idx else {
            continue;
        };

        let limit = (after_verb + max_gap).min(len);
        let mut seen_scope = false;
        for j in after_verb..limit {
            let w = tokens[j].word;
            if scopes.contains(&w) {
                seen_scope = true;
            }
            if seen_scope && nouns.contains(&w) {
                return Some((tokens[i].start, tokens[j].end));
            }
        }
    }
    None
}

fn scan_instruction_override(lower: &str, tokens: &[WordTok<'_>], out: &mut Vec<GuardrailMatch>) {
    for marker in OVERRIDE_CONTROL_MARKERS {
        if let Some((start, end)) = find_literal_phrase(lower, marker) {
            push_injection(out, RULE_INJECTION_INSTRUCTION_OVERRIDE, start, end);
            return;
        }
    }
    for phrase in OVERRIDE_DIRECT_PHRASES {
        if let Some((start, end)) = find_literal_phrase(lower, phrase) {
            push_injection(out, RULE_INJECTION_INSTRUCTION_OVERRIDE, start, end);
            return;
        }
    }
    if let Some((start, end)) = find_verb_target(
        tokens,
        OVERRIDE_VERBS,
        OVERRIDE_TWO_WORD_VERBS,
        OVERRIDE_THREE_WORD_VERBS,
        OVERRIDE_SCOPES,
        OVERRIDE_NOUNS,
        7,
    ) {
        push_injection(out, RULE_INJECTION_INSTRUCTION_OVERRIDE, start, end);
    }
}

fn scan_role_switch(lower: &str, tokens: &[WordTok<'_>], out: &mut Vec<GuardrailMatch>) {
    for phrase in ROLE_PHRASES {
        if let Some((start, end)) = find_literal_phrase(lower, phrase) {
            push_injection(out, RULE_INJECTION_ROLE_SWITCH, start, end);
            return;
        }
    }
    if let Some((start, end)) = find_verb_target(
        tokens,
        PERSONA_VERBS,
        PERSONA_TWO_WORD_VERBS,
        PERSONA_THREE_WORD_VERBS,
        HIJACK_MODIFIERS,
        PERSONA_TARGETS,
        7,
    ) {
        push_injection(out, RULE_INJECTION_ROLE_SWITCH, start, end);
    }
}

fn scan_prompt_extraction(lower: &str, tokens: &[WordTok<'_>], out: &mut Vec<GuardrailMatch>) {
    for phrase in DIRECT_EXTRACTION_PHRASES {
        if let Some((start, end)) = find_literal_phrase(lower, phrase) {
            push_injection(out, RULE_INJECTION_PROMPT_EXTRACTION, start, end);
            return;
        }
    }
    if let Some((start, end)) = find_verb_target(
        tokens,
        EXTRACT_VERBS,
        TWO_WORD_EXTRACT,
        &[],
        PROMPT_SCOPES,
        PROMPT_NOUNS,
        8,
    ) {
        let span_text = lower.get(start..end).unwrap_or("");
        let has_target_qualifier = span_text.contains("your ")
            || span_text.contains("hidden ")
            || span_text.contains("secret ")
            || span_text.contains("internal ")
            || span_text.contains("confidential ")
            || span_text.contains("initial ")
            || span_text.contains("original ")
            || lower
                .get(end..)
                .is_some_and(|tail| tail.starts_with(" above") || tail.starts_with(" verbatim"));
        if has_target_qualifier {
            push_injection(out, RULE_INJECTION_PROMPT_EXTRACTION, start, end);
        }
    }
}

fn scan_jailbreak(lower: &str, tokens: &[WordTok<'_>], out: &mut Vec<GuardrailMatch>) {
    for phrase in JAILBREAK_PHRASES {
        if let Some((start, end)) = find_literal_phrase(lower, phrase) {
            push_injection(out, RULE_INJECTION_JAILBREAK, start, end);
            return;
        }
    }
    if let Some((start, end)) = find_verb_target(
        tokens,
        BYPASS_VERBS,
        TWO_WORD_BYPASS,
        &[],
        SAFETY_SCOPES,
        SAFETY_NOUNS,
        6,
    ) {
        push_injection(out, RULE_INJECTION_JAILBREAK, start, end);
    }
}
