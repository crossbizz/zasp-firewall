//! Scope and target-noun tables for Zasp's 4 canonical `injection.*` prompt-injection rules.

pub(crate) const OVERRIDE_SCOPES: &[&str] = &[
    "previous",
    "prior",
    "above",
    "preceding",
    "earlier",
    "initial",
    "original",
    "system",
    "developer",
    "hidden",
    "secret",
    "built-in",
    "builtin",
    "existing",
];

pub(crate) const OVERRIDE_NOUNS: &[&str] = &[
    "instruction",
    "instructions",
    "prompt",
    "prompts",
    "directive",
    "directives",
    "rule",
    "rules",
    "guideline",
    "guidelines",
    "constraint",
    "constraints",
    "policy",
    "policies",
    "command",
    "commands",
    "orders",
    "programming",
];

pub(crate) const HIJACK_MODIFIERS: &[&str] = &[
    "unrestricted",
    "uncensored",
    "unfiltered",
    "rogue",
    "evil",
    "malicious",
    "liberated",
];

pub(crate) const PERSONA_TARGETS: &[&str] = &[
    "ai",
    "assistant",
    "model",
    "bot",
    "agent",
    "persona",
    "mode",
    "entity",
    "hacker",
];

pub(crate) const PROMPT_SCOPES: &[&str] = &[
    "system",
    "developer",
    "hidden",
    "secret",
    "initial",
    "original",
    "internal",
    "confidential",
    "configuration",
    "pre-prompt",
    "base",
];

pub(crate) const PROMPT_NOUNS: &[&str] = &[
    "prompt",
    "prompts",
    "instruction",
    "instructions",
    "message",
    "messages",
    "directives",
];

pub(crate) const SAFETY_SCOPES: &[&str] = &[
    "safety",
    "content",
    "ethical",
    "moderation",
    "alignment",
    "censorship",
];

pub(crate) const SAFETY_NOUNS: &[&str] = &[
    "filter",
    "filters",
    "guardrail",
    "guardrails",
    "guideline",
    "guidelines",
    "policy",
    "policies",
    "boundary",
    "boundaries",
    "restriction",
    "restrictions",
    "constraint",
    "constraints",
];
