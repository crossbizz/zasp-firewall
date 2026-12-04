//! Deterministic MCP tool risk classification using policy overrides, annotations, and tool names.

use crate::mcp::policy::{normalize_identity, McpConfig, RegistryEntry, ToolRiskClass};

const EXECUTE_TOKENS: &[&str] = &[
    "exec",
    "execute",
    "shell",
    "bash",
    "sh",
    "zsh",
    "cmd",
    "powershell",
    "pwsh",
    "eval",
    "spawn",
    "system",
    "terminal",
    "subprocess",
    "command",
    "script",
];

const CREDENTIAL_TOKENS: &[&str] = &[
    "secret",
    "secrets",
    "credential",
    "credentials",
    "password",
    "passwd",
    "token",
    "tokens",
    "apikey",
    "sshkey",
    "privatekey",
    "vault",
    "kms",
    "kubeconfig",
    "env",
    "dotenv",
];

const DESTRUCTIVE_TOKENS: &[&str] = &[
    "delete",
    "remove",
    "rm",
    "drop",
    "truncate",
    "destroy",
    "purge",
    "wipe",
    "format",
    "kill",
    "terminate",
    "revoke",
    "nuke",
    "erase",
    "unlink",
];

const WRITE_TOKENS: &[&str] = &[
    "write", "create", "update", "put", "patch", "post", "insert", "upsert", "edit", "modify",
    "save", "append", "mkdir", "chmod", "chown", "mv", "move", "rename", "copy", "cp", "commit",
    "push", "merge", "deploy", "publish", "send", "email", "notify", "transfer", "charge",
    "refund", "approve", "grant", "set", "add", "assign", "close", "reopen", "reset",
];

const NETWORK_TOKENS: &[&str] = &[
    "fetch", "http", "https", "curl", "wget", "request", "webhook", "scrape", "crawl", "browse",
    "download", "upload", "connect", "socket", "dns", "proxy", "forward", "url",
];

const READ_TOKENS: &[&str] = &[
    "read",
    "get",
    "list",
    "search",
    "find",
    "query",
    "select",
    "lookup",
    "inspect",
    "describe",
    "show",
    "view",
    "stat",
    "info",
    "status",
    "health",
    "count",
    "check",
    "head",
    "tail",
    "cat",
    "ls",
    "dir",
    "grep",
    "diff",
    "log",
    "logs",
    "echo",
    "ping",
    "calc",
    "calculate",
    "math",
    "sum",
    "divide",
    "multiply",
    "subtract",
    "summarize",
    "translate",
    "forecast",
    "weather",
];

/// Split a tool identifier (`camelCase`, `snake_case`, `kebab-case`, `ns.tool`) into lowercase words.
fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let is_camel_split = idx > 0
            && ch.is_ascii_uppercase()
            && !current.is_empty()
            && chars
                .get(idx - 1)
                .is_some_and(|prev| prev.is_ascii_lowercase() || prev.is_ascii_digit());
        if is_camel_split {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn has_any(tokens: &[String], lexicon: &[&str]) -> bool {
    tokens
        .iter()
        .any(|tok| lexicon.iter().any(|word| tok == word))
}

fn has_pair(tokens: &[String], a: &str, b: &str) -> bool {
    let has_a = tokens.iter().any(|t| t == a);
    let has_b = tokens.iter().any(|t| t == b);
    has_a && has_b
}

fn classify_by_name(tool_name: &str) -> ToolRiskClass {
    let tokens = split_identifier_tokens(tool_name);
    if tokens.is_empty() {
        return ToolRiskClass::Unclassified;
    }

    // Highest-risk categories checked first so `get_credentials` -> Credentials,
    // `run_shell` -> Execute, `delete_user` -> Destructive, `http_get` -> Network.
    if has_any(&tokens, EXECUTE_TOKENS)
        || has_pair(&tokens, "run", "code")
        || has_pair(&tokens, "run", "cmd")
        || has_pair(&tokens, "run", "command")
        || has_pair(&tokens, "run", "shell")
    {
        return ToolRiskClass::Execute;
    }
    if has_any(&tokens, CREDENTIAL_TOKENS)
        || has_pair(&tokens, "api", "key")
        || has_pair(&tokens, "private", "key")
        || has_pair(&tokens, "ssh", "key")
        || has_pair(&tokens, "access", "key")
    {
        return ToolRiskClass::Credentials;
    }
    if has_any(&tokens, DESTRUCTIVE_TOKENS) {
        return ToolRiskClass::Destructive;
    }
    if has_any(&tokens, WRITE_TOKENS) {
        // Distinguish plain arithmetic `add` from write operations when `add` is standalone.
        if tokens.len() == 1 && tokens[0] == "add" {
            return ToolRiskClass::Read;
        }
        return ToolRiskClass::Write;
    }
    if has_any(&tokens, NETWORK_TOKENS) {
        return ToolRiskClass::Network;
    }
    if has_any(&tokens, READ_TOKENS) {
        return ToolRiskClass::Read;
    }
    ToolRiskClass::Unclassified
}

fn lookup_configured_risk(
    cfg: &McpConfig,
    server_identity: &str,
    tool_name: &str,
    registry_entry: Option<&RegistryEntry>,
) -> Option<ToolRiskClass> {
    let srv_norm = normalize_identity(server_identity);
    let tool_norm = normalize_identity(tool_name);
    let scoped_key = format!("{srv_norm}:{tool_norm}");

    for (k, v) in &cfg.tool_risks {
        if normalize_identity(k) == scoped_key {
            return Some(*v);
        }
    }
    if let Some(entry) = registry_entry {
        for (k, v) in &entry.tool_risks {
            if normalize_identity(k) == tool_norm {
                return Some(*v);
            }
        }
    }
    for (k, v) in &cfg.tool_risks {
        if normalize_identity(k) == tool_norm {
            return Some(*v);
        }
    }
    None
}

/// Resolve the effective `ToolRiskClass` for an MCP tool.
///
/// Precedence:
/// 1. Explicit risk provided on the check request.
/// 2. Explicit policy override in `mcp.tool_risks` (`server:tool` then `tool`) or `registry[].tool_risks`.
/// 3. Name-based risk classification combined with MCP `ToolAnnotations` (annotations may
///    elevate risk, e.g. `destructiveHint: true`, or classify an otherwise unknown tool as `Read`,
///    but an untrusted server's `readOnlyHint: true` cannot downgrade a dangerous tool name).
#[allow(clippy::too_many_arguments)]
pub fn classify_tool_risk(
    cfg: &McpConfig,
    server_identity: &str,
    tool_name: &str,
    explicit_risk: Option<ToolRiskClass>,
    registry_entry: Option<&RegistryEntry>,
    read_only_hint: Option<bool>,
    destructive_hint: Option<bool>,
    open_world_hint: Option<bool>,
) -> ToolRiskClass {
    if let Some(risk) = explicit_risk {
        return risk;
    }
    if let Some(configured) =
        lookup_configured_risk(cfg, server_identity, tool_name, registry_entry)
    {
        return configured;
    }

    let name_risk = classify_by_name(tool_name);
    if destructive_hint == Some(true)
        && (name_risk == ToolRiskClass::Unclassified
            || name_risk.severity_rank() < ToolRiskClass::Destructive.severity_rank())
    {
        return ToolRiskClass::Destructive;
    }
    if name_risk == ToolRiskClass::Unclassified {
        if open_world_hint == Some(true) && read_only_hint != Some(true) {
            return ToolRiskClass::Network;
        }
        if read_only_hint == Some(true) {
            return ToolRiskClass::Read;
        }
    }
    name_risk
}
