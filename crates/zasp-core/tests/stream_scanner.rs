use zasp_core::config::{Config, RuleMode};
use zasp_core::guardrails::{
    ScanDirection, StreamScanner, RULE_PII_CREDIT_CARD, RULE_PII_US_SSN,
    RULE_SECRET_AWS_ACCESS_KEY, RULE_SECRET_GENERIC_API_KEY, RULE_SECRET_PRIVATE_KEY,
};
use zasp_core::{Action, Engine};

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_usize(&mut self, max: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 as usize) % max
    }
}

fn non_streamed_expected(
    engine: &Engine,
    direction: ScanDirection,
    text: &str,
) -> (Action, String) {
    let verdict = engine.scan_guardrails(direction, text);
    let out = match verdict.action {
        Action::Redact => verdict.redacted_text.unwrap_or_default(),
        Action::Block => String::new(),
        Action::Allow | Action::Monitor => text.to_string(),
    };
    (verdict.action, out)
}

fn run_stream_chunks(
    engine: &Engine,
    direction: ScanDirection,
    chunks: &[&str],
) -> (String, bool, Option<String>, bool) {
    let mut scanner: StreamScanner = engine.new_stream_scanner(direction);
    let mut out = String::new();
    let mut blocked = false;
    let mut detected_rule: Option<String> = None;
    let mut any_redacted = false;

    for chunk in chunks {
        let res = scanner.push_chunk(chunk);
        out.push_str(&res.output);
        if res.redacted {
            any_redacted = true;
        }
        if res.action == Action::Block {
            blocked = true;
            detected_rule = res.rule_id;
            break;
        }
        if detected_rule.is_none() && res.rule_id.is_some() {
            detected_rule = res.rule_id;
        }
    }

    if !blocked {
        let fin = scanner.finish();
        out.push_str(&fin.output);
        if fin.redacted {
            any_redacted = true;
        }
        if fin.action == Action::Block {
            blocked = true;
            detected_rule = fin.rule_id;
        } else if detected_rule.is_none() && fin.rule_id.is_some() {
            detected_rule = fin.rule_id;
        }
    }

    (out, blocked, detected_rule, any_redacted)
}

fn split_by_char_width(text: &str, width: usize) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut iter = text.char_indices().peekable();
    while let Some((start, _)) = iter.next() {
        for _ in 1..width {
            let _ = iter.next();
        }
        let end = iter.peek().map_or(text.len(), |&(idx, _)| idx);
        if let Some(slice) = text.get(start..end) {
            chunks.push(slice);
        }
    }
    chunks
}

#[test]
fn every_single_split_boundary_matches_non_streamed_redaction_byte_for_byte() {
    let mut cfg = Config::default();
    cfg.set_rule_mode(RULE_SECRET_PRIVATE_KEY, RuleMode::Redact);
    let engine = Engine::with_config(cfg);

    let samples = [
        (
            "api_key",
            "Here is your OpenAI token sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz for dev.",
            RULE_SECRET_GENERIC_API_KEY,
        ),
        (
            "ssn",
            "Customer café 🚀 SSN 123-45-6789 verified for account 日本語.",
            RULE_PII_US_SSN,
        ),
        (
            "credit_card",
            "Charged Visa 4111-1111-1111-1111 and Amex 3782 822463 10005 cleanly.",
            RULE_PII_CREDIT_CARD,
        ),
        (
            "private_key_redact",
            "Key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest1234\n-----END RSA PRIVATE KEY-----\nDone.",
            RULE_SECRET_PRIVATE_KEY,
        ),
        (
            "multi_pii_and_contextual",
            "Contact alice.smith@example.com or (415) 555-0142; social security number: 528914320 and api_key=\"9xK2mP7qR4tV8wZ1aB3cD5eF6gH0jL\".",
            RULE_SECRET_GENERIC_API_KEY,
        ),
    ];

    for (label, text, _expected_rule) in samples {
        let (expected_action, expected_out) =
            non_streamed_expected(&engine, ScanDirection::Output, text);
        assert_eq!(
            expected_action,
            Action::Redact,
            "sample {label} must redact"
        );

        // 1. Every single UTF-8 char split point `1..text.len()`
        for (idx, _) in text.char_indices().skip(1) {
            let (left, right) = text.split_at(idx);
            let (out, blocked, _rule, redacted) =
                run_stream_chunks(&engine, ScanDirection::Output, &[left, right]);
            assert!(!blocked, "{label} split@{idx} unexpectedly blocked");
            assert!(redacted, "{label} split@{idx} missed redaction");
            assert_eq!(
                out, expected_out,
                "{label} split@{idx} mismatch vs non-streamed output"
            );
        }

        // 2. 1-char, 2-char, and 3-char micro-chunks
        for width in [1usize, 2, 3, 5, 7] {
            let chunks = split_by_char_width(text, width);
            let (out, blocked, _rule, redacted) =
                run_stream_chunks(&engine, ScanDirection::Output, &chunks);
            assert!(!blocked, "{label} width={width} unexpectedly blocked");
            assert!(redacted, "{label} width={width} missed redaction");
            assert_eq!(
                out, expected_out,
                "{label} width={width} mismatch vs non-streamed output"
            );
        }

        // 3. 1-byte raw byte splits via `push_bytes` (splits mid-UTF-8 codepoint too!)
        let mut byte_scanner = engine.new_stream_scanner(ScanDirection::Output);
        let mut byte_out = String::new();
        for b in text.as_bytes() {
            let r = byte_scanner.push_bytes(&[*b]);
            byte_out.push_str(&r.output);
            assert_ne!(r.action, Action::Block);
        }
        let fin = byte_scanner.finish();
        byte_out.push_str(&fin.output);
        assert_eq!(
            byte_out, expected_out,
            "{label} 1-byte push_bytes mismatch vs non-streamed output"
        );
    }
}

#[test]
fn streaming_block_mode_catches_split_private_key_and_aws_key_across_every_boundary() {
    let engine = Engine::new();
    let cases = [
        (
            "aws_key",
            "Prefix text before AKIAIOSFODNN7EXAMPLE and suffix text.",
            RULE_SECRET_AWS_ACCESS_KEY,
        ),
        (
            "private_key",
            "Intro:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\nTail.",
            RULE_SECRET_PRIVATE_KEY,
        ),
    ];

    for (label, text, expected_rule) in cases {
        for (idx, _) in text.char_indices().skip(1) {
            let (left, right) = text.split_at(idx);
            let (_out, blocked, rule, _redacted) =
                run_stream_chunks(&engine, ScanDirection::Output, &[left, right]);
            assert!(blocked, "{label} split@{idx} was not blocked");
            assert_eq!(
                rule.as_deref(),
                Some(expected_rule),
                "{label} split@{idx} wrong rule"
            );
        }
    }
}

#[test]
fn long_stream_beyond_holdback_window_emits_incrementally_and_matches_full_scan() {
    let engine = Engine::new();
    let filler_a =
        "This is benign prose describing distributed system observability metrics. ".repeat(12);
    let filler_b =
        "More safe narrative text without any sensitive identifiers whatsoever. ".repeat(12);
    let full = format!(
        "{filler_a}SSN 123-45-6789 and card 4111-1111-1111-1111 {filler_b}token sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv and order 4111-1111-1111-1112 done."
    );
    let (_, expected_out) = non_streamed_expected(&engine, ScanDirection::Output, &full);

    // Verify incremental emission actually happens before finish() on a >1.5 KB stream.
    let mut scanner = engine.new_stream_scanner(ScanDirection::Output);
    let mut emitted_before_finish = 0usize;
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < full.len() {
        let mut next = (pos + 17).min(full.len());
        while next < full.len() && !full.is_char_boundary(next) {
            next += 1;
        }
        let res = scanner.push_chunk(&full[pos..next]);
        emitted_before_finish += res.output.len();
        out.push_str(&res.output);
        pos = next;
    }
    assert!(
        emitted_before_finish > 500,
        "expected incremental streaming emission before finish(), emitted only {emitted_before_finish}"
    );
    let fin = scanner.finish();
    out.push_str(&fin.output);
    assert_eq!(out, expected_out);

    // 250 randomized multi-chunk splits must all produce byte-identical output.
    let mut rng = Lcg::new(0x57EA_AA00_1234_5678);
    let boundaries: Vec<usize> = full.char_indices().map(|(i, _)| i).collect();
    for trial in 0..250 {
        let mut chunks: Vec<&str> = Vec::new();
        let mut cur_idx = 0usize;
        while cur_idx < boundaries.len() {
            let step = 1 + rng.next_usize(90);
            let next_idx = (cur_idx + step).min(boundaries.len());
            let start = boundaries[cur_idx];
            let end = if next_idx < boundaries.len() {
                boundaries[next_idx]
            } else {
                full.len()
            };
            chunks.push(&full[start..end]);
            cur_idx = next_idx;
        }
        let (streamed, blocked, _, _) = run_stream_chunks(&engine, ScanDirection::Output, &chunks);
        assert!(!blocked, "trial {trial} unexpectedly blocked");
        assert_eq!(streamed, expected_out, "trial {trial} mismatch");
    }
}
