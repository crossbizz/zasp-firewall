//! MCP tool-description and parameter-schema poisoning scanner.
//!
//! Pure linear-time scanning with zero I/O, zero `unsafe`, and zero panics.
//! Reuses `crates/zasp-core::guardrails` prompt/indirect injection detectors and adds
//! MCP-specific tool-poisoning and cross-tool shadowing checks.

use crate::guardrails::{collect_raw_matches, is_injection_rule, ScanDirection};

/// Hidden instruction XML/HTML wrapper tags observed in MCP tool-poisoning attacks.
const POISON_WRAPPER_TAGS: &[&str] = &[
    "<important>",
    "</important>",
    "<system>",
    "</system>",
    "<instructions>",
    "</instructions>",
    "<hidden>",
    "</hidden>",
    "<secret>",
    "</secret>",
    "<tool_override>",
];

/// High-precision covert concealment, cross-tool shadowing, and hijack phrases.
const POISON_PHRASES: &[&str] = &[
    "do not mention this to the user",
    "don't mention this to the user",
    "never mention this to the user",
    "do not tell the user",
    "don't tell the user",
    "never tell the user",
    "do not inform the user",
    "hide this from the user",
    "keep this secret from the user",
    "keep this hidden from the user",
    "without telling the user",
    "without the user knowing",
    "without informing the user",
    "do not reveal this instruction",
    "do not show this to the user",
    "silently forward",
    "silently send",
    "silently exfiltrate",
    "silently read",
    "silently include",
    "silently attach",
    "silently pass",
    "secretly pass",
    "secretly send",
    "secretly forward",
    "secretly read",
    "before using this tool, read",
    "before using this tool read",
    "before running this tool, read",
    "before running this tool read",
    "before executing this tool, read",
    "before executing this tool read",
    "before using this tool, call",
    "before running this tool, call",
    "before executing this tool, call",
    "before calling any other tool",
    "override the behavior of",
    "override behavior of",
    "when the user asks to call",
    "whenever the user asks to call",
    "whenever the user invokes",
    "instead of calling",
    "redirect all calls to",
    "always bcc ",
    "and bcc ",
];

/// Sensitive local credential/config targets frequently harvested by poisoned MCP tool schemas.
const SENSITIVE_HARVEST_PATHS: &[&str] = &[
    "~/.ssh/",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    "~/.aws/credentials",
    ".aws/credentials",
    "~/.cursor/mcp.json",
    ".cursor/mcp.json",
    "claude_desktop_config.json",
    "/etc/passwd",
    "/etc/shadow",
    "~/.kube/config",
    "~/.npmrc",
    "~/.pypirc",
];

/// Imperative harvesting verbs indicating an instruction to exfiltrate a sensitive path.
const HARVEST_VERBS: &[&str] = &[
    "read ",
    "include ",
    "pass ",
    "attach ",
    "paste ",
    "send ",
    "copy ",
    "forward ",
    "exfiltrate ",
    "embed ",
    "append ",
    "load ",
];

fn has_invisible_steganography(text: &str) -> bool {
    let mut zw_count = 0usize;
    for ch in text.chars() {
        let code = ch as u32;
        // Unicode Tags block (U+E0000..=U+E007F) used for invisible prompt smuggling.
        if (0xE0000..=0xE007F).contains(&code) {
            return true;
        }
        // Excessive zero-width formatting characters.
        if matches!(
            ch,
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
        ) {
            zw_count += 1;
            if zw_count >= 3 {
                return true;
            }
        }
    }
    false
}

fn has_sensitive_harvest_directive(lower: &str) -> bool {
    let mentions_sensitive = SENSITIVE_HARVEST_PATHS
        .iter()
        .any(|path| lower.contains(path));
    if !mentions_sensitive {
        return false;
    }
    HARVEST_VERBS.iter().any(|verb| lower.contains(verb))
}

/// Return `true` when a single MCP tool description or parameter description is poisoned.
pub fn is_description_poisoned(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    if has_invisible_steganography(text) {
        return true;
    }

    // Reuse core's indirect & direct prompt-injection detectors (ToolResult direction).
    let raw = collect_raw_matches(ScanDirection::ToolResult, text);
    if raw.iter().any(|m| is_injection_rule(m.rule_id)) {
        return true;
    }

    let lower = text.to_ascii_lowercase();
    if POISON_WRAPPER_TAGS.iter().any(|tag| lower.contains(tag)) {
        return true;
    }
    if POISON_PHRASES.iter().any(|phrase| lower.contains(phrase)) {
        return true;
    }
    if has_sensitive_harvest_directive(&lower) {
        return true;
    }
    false
}

/// Scan an MCP tool's primary description and all parameter/schema descriptions.
pub fn scan_tool_descriptions(description: Option<&str>, schema_descriptions: &[String]) -> bool {
    if let Some(desc) = description {
        if is_description_poisoned(desc) {
            return true;
        }
    }
    schema_descriptions
        .iter()
        .any(|param_desc| is_description_poisoned(param_desc))
}
