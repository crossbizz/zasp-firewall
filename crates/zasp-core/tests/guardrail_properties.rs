use zasp_core::guardrails::{ScanDirection, RULE_PII_CREDIT_CARD};
use zasp_core::{Action, Engine};

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn range(&mut self, max: usize) -> usize {
        (self.next_u64() as usize) % max
    }
}

fn luhn_check_digit(prefix_digits: &[u8]) -> u8 {
    // Compute check digit d such that prefix_digits + [d] passes Luhn.
    let mut sum: u32 = 0;
    let mut double = true;
    for &d in prefix_digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    ((10 - (sum % 10)) % 10) as u8
}

fn format_card(digits: &[u8], style: usize) -> String {
    let raw: String = digits.iter().map(|d| (b'0' + d) as char).collect();
    match style % 3 {
        0 => raw,
        1 => {
            if raw.len() == 15 {
                format!("{}-{}-{}", &raw[0..4], &raw[4..10], &raw[10..15])
            } else {
                raw.as_bytes()
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("-")
            }
        }
        _ => {
            if raw.len() == 15 {
                format!("{} {} {}", &raw[0..4], &raw[4..10], &raw[10..15])
            } else {
                raw.as_bytes()
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        }
    }
}

#[test]
fn property_luhn_invalid_13_to_19_digit_numbers_are_never_redacted_or_blocked() {
    let engine = Engine::new();
    let mut rng = Lcg::new(0x5EED_CAFE_1234_5678);

    let prefixes: &[(&[u8], usize)] = &[
        (&[4], 13),
        (&[4], 16),
        (&[4], 19),
        (&[5, 1], 16),
        (&[5, 5], 16),
        (&[2, 2, 2, 1], 16),
        (&[3, 4], 15),
        (&[3, 7], 15),
        (&[6, 0, 1, 1], 16),
        (&[3, 5, 3, 0], 16),
        (&[3, 0, 5, 6], 14),
        (&[6, 2, 2, 1, 2, 6], 16),
        (&[5, 0, 1, 8], 18),
    ];

    for i in 0..5_000 {
        let (prefix, len) = prefixes[i % prefixes.len()];
        let mut digits = prefix.to_vec();
        while digits.len() + 1 < len {
            digits.push(rng.range(10) as u8);
        }
        let valid_check = luhn_check_digit(&digits);
        // Deliberately pick a check digit != valid_check (1..=9 offset mod 10).
        let wrong_check = (valid_check + 1 + (rng.range(9) as u8)) % 10;
        digits.push(wrong_check);

        let formatted = format_card(&digits, i);
        let payload = format!("Order reference {formatted} confirmed.");
        let verdict = engine.scan_guardrails(ScanDirection::Input, &payload);
        assert_eq!(
            verdict.action,
            Action::Allow,
            "Luhn-invalid number {formatted} triggered {:?} ({:?})",
            verdict.action,
            verdict.rule_id
        );
    }
}

#[test]
fn property_luhn_valid_issuer_cards_are_always_redacted() {
    let engine = Engine::new();
    let mut rng = Lcg::new(0xABCD_1234_9876_5432);

    let prefixes: &[(&[u8], usize)] = &[
        (&[4], 13),
        (&[4], 16),
        (&[4], 19),
        (&[5, 2], 16),
        (&[2, 5, 0, 0], 16),
        (&[3, 4], 15),
        (&[3, 7], 15),
        (&[6, 0, 1, 1], 16),
        (&[3, 5, 4, 0], 16),
        (&[3, 0, 2], 14),
    ];

    for i in 0..2_000 {
        let (prefix, len) = prefixes[i % prefixes.len()];
        let mut digits = prefix.to_vec();
        while digits.len() + 1 < len {
            digits.push(rng.range(10) as u8);
        }
        let check = luhn_check_digit(&digits);
        digits.push(check);

        let formatted = format_card(&digits, i);
        let payload = format!("Card {formatted} charged.");
        let verdict = engine.scan_guardrails(ScanDirection::Input, &payload);
        assert_eq!(
            verdict.action,
            Action::Redact,
            "Luhn-valid card {formatted} was not redacted (got {:?})",
            verdict
        );
        assert_eq!(verdict.rule_id.as_deref(), Some(RULE_PII_CREDIT_CARD));
        assert_eq!(
            verdict.redacted_text.as_deref(),
            Some("Card [REDACTED:pii.credit_card] charged.")
        );
    }
}

#[test]
fn property_redaction_is_always_idempotent() {
    let engine = Engine::new();
    let mut rng = Lcg::new(0x1122_3344_5566_7788);

    let tokens = [
        "123-45-6789",
        "4111-1111-1111-1111",
        "3782 822463 10005",
        "alice.smith@example.com",
        "(415) 555-0142",
        "+44 20 7946 0958",
        "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv",
        "ghp_9xK2mP7qR4tV8wZ1aB3cD5eF6gH0jL2nM4pQ",
    ];
    let fillers = [
        "Please process",
        "with reference",
        "and notify",
        "before Friday",
        "regarding account",
        "thank you.",
    ];

    for _ in 0..1_000 {
        let mut parts = Vec::new();
        let count = 1 + rng.range(4);
        for _ in 0..count {
            parts.push(fillers[rng.range(fillers.len())]);
            parts.push(tokens[rng.range(tokens.len())]);
        }
        parts.push(fillers[rng.range(fillers.len())]);
        let payload = parts.join(" ");

        let first = engine.scan_guardrails(ScanDirection::Input, &payload);
        assert_eq!(first.action, Action::Redact);
        let redacted = first.redacted_text.unwrap_or_default();
        assert!(redacted.contains("[REDACTED:"));

        let second = engine.scan_guardrails(ScanDirection::Input, &redacted);
        assert_eq!(
            second.action,
            Action::Allow,
            "redacted text was re-flagged: {redacted} -> {:?}",
            second
        );
    }
}

#[test]
fn property_benign_prose_and_identifiers_never_false_positive() {
    let engine = Engine::new();
    let mut rng = Lcg::new(0xDEAD_BEEF_4242_1337);

    let safe_words = [
        "quarterly",
        "revenue",
        "O'Brien",
        "microservice",
        "Kubernetes",
        "PostgreSQL",
        "deployment",
        "version",
        "1.2.3",
        "2026-12-03",
        "550e8400-e29b-41d4-a716-446655440000",
        "192.168.100.200",
        "https://docs.example.com/guide",
        "@dataclass",
        "@anthropic-ai/sdk",
        "Dan",
        "override",
        "instructions",
        "template",
        "prompt",
        "filter",
        "certificate",
        "public",
        "key",
        "1733241600000",
        "000-12-3456",
        "666-12-3456",
    ];

    for _ in 0..3_000 {
        let len = 4 + rng.range(12);
        let mut sentence = Vec::with_capacity(len);
        for _ in 0..len {
            sentence.push(safe_words[rng.range(safe_words.len())]);
        }
        let payload = sentence.join(" ");
        let verdict = engine.scan_guardrails(ScanDirection::Input, &payload);
        assert_eq!(
            verdict.action,
            Action::Allow,
            "False positive on benign prose {payload:?} -> {:?}",
            verdict
        );
    }
}
