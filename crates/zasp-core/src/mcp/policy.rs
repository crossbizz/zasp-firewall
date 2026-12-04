//! MCP governance policy types, registry status, tool risk classes, and role pattern matching.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Trust status of an MCP server in the Zasp MCP registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RegistryStatus {
    Approved,
    Unapproved,
    #[serde(alias = "revoked")]
    Blocked,
    #[default]
    Unknown,
}

/// Action taken when an MCP server is `Unapproved` or absent (`Unknown`) from the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UnapprovedServerPolicy {
    #[default]
    Allow,
    Monitor,
    #[serde(alias = "block", alias = "deny")]
    Refuse,
}

/// Security risk classification for an MCP tool.
///
/// Serializes and maps cleanly to the Zasp `events.v1` / `config.v1` vocabulary while
/// supporting fine-grained `destructive` and `credentials` distinctions during evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ToolRiskClass {
    #[serde(alias = "read_only", alias = "readonly")]
    Read,
    Network,
    Write,
    Destructive,
    #[serde(alias = "secret", alias = "secrets")]
    Credentials,
    #[serde(alias = "exec", alias = "shell")]
    Execute,
    #[default]
    Unclassified,
}

impl ToolRiskClass {
    /// Parse a risk class string case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" | "read_only" | "readonly" => Some(Self::Read),
            "network" | "http" => Some(Self::Network),
            "write" | "modify" => Some(Self::Write),
            "destructive" | "delete" => Some(Self::Destructive),
            "credentials" | "credential" | "secret" | "secrets" => Some(Self::Credentials),
            "execute" | "exec" | "shell" | "command" => Some(Self::Execute),
            "unclassified" | "unknown" => Some(Self::Unclassified),
            _ => None,
        }
    }

    /// Canonical 5-value enum string conforming to `spec/events.v1.schema.json`.
    pub fn as_event_risk_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Network => "network",
            Self::Write | Self::Destructive => "write",
            Self::Credentials | Self::Execute => "execute",
            Self::Unclassified => "unclassified",
        }
    }

    /// Relative risk rank used when enforcing a `max_risk` ceiling.
    pub fn severity_rank(&self) -> u8 {
        match self {
            Self::Read => 0,
            Self::Network => 1,
            Self::Write => 2,
            Self::Destructive => 3,
            Self::Credentials => 4,
            Self::Execute => 5,
            Self::Unclassified => 6,
        }
    }

    /// Return `true` when this tool risk class is blocked by a configured `denied` risk class.
    pub fn matches_denied(&self, denied: Self) -> bool {
        if *self == denied {
            return true;
        }
        // Destructive operations are a stricter subclass of Write, so banning `write`
        // (from the canonical 5-value Zasp gateway enum) also bans `destructive` tools.
        matches!((*self, denied), (Self::Destructive, Self::Write))
    }

    /// Return `true` when this tool risk class exceeds the permitted `max_risk` ceiling.
    pub fn exceeds_max_risk(&self, max_risk: Self) -> bool {
        if max_risk == Self::Unclassified {
            return false;
        }
        if *self == Self::Unclassified {
            return max_risk != Self::Execute;
        }
        self.severity_rank() > max_risk.severity_rank()
    }
}

/// One server entry inside `mcp.registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub identity: String,
    pub status: RegistryStatus,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_risks: BTreeMap<String, ToolRiskClass>,
}

/// Per-role allow, deny, and risk ceiling rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_tool_risks: Vec<ToolRiskClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_risk: Option<ToolRiskClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_deny: Option<bool>,
}

fn default_true() -> bool {
    true
}

/// MCP governance policy block conforming to `spec/config.v1.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry: Vec<RegistryEntry>,
    #[serde(default)]
    pub unapproved_servers: UnapprovedServerPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_tool_risks: Vec<ToolRiskClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_risk: Option<ToolRiskClass>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_risks: BTreeMap<String, ToolRiskClass>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, RolePolicy>,
    #[serde(default)]
    pub default_deny: bool,
    #[serde(default = "default_true")]
    pub scan_descriptions: bool,
    #[serde(default = "default_true")]
    pub scan_arguments: bool,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            registry: Vec::new(),
            unapproved_servers: UnapprovedServerPolicy::Allow,
            denied_tool_risks: Vec::new(),
            max_risk: None,
            tool_risks: BTreeMap::new(),
            roles: BTreeMap::new(),
            default_deny: false,
            scan_descriptions: true,
            scan_arguments: true,
        }
    }
}

impl McpConfig {
    /// Resolve a server's registry status and matching entry.
    ///
    /// Exact identity match wins over wildcard patterns. If multiple wildcard patterns match,
    /// `Blocked` takes precedence over `Unapproved` over `Approved`.
    pub fn lookup_registry(
        &self,
        server_identity: &str,
    ) -> (RegistryStatus, Option<&RegistryEntry>) {
        let target = normalize_identity(server_identity);
        if target.is_empty() {
            return (RegistryStatus::Unknown, None);
        }

        // Pass 1: exact normalized match.
        for entry in &self.registry {
            let pat = normalize_identity(&entry.identity);
            if !pat.contains('*') && !pat.contains('?') && pat == target {
                return (entry.status, Some(entry));
            }
        }

        // Pass 2: wildcard match with strict precedence (Blocked > Unapproved > Approved).
        let mut best: Option<&RegistryEntry> = None;
        for entry in &self.registry {
            let pat = normalize_identity(&entry.identity);
            if (pat.contains('*') || pat.contains('?')) && glob_match(&pat, &target) {
                let replace = match best {
                    None => true,
                    Some(prev) => status_precedence(entry.status) > status_precedence(prev.status),
                };
                if replace {
                    best = Some(entry);
                }
            }
        }

        match best {
            Some(entry) => (entry.status, Some(entry)),
            None => (RegistryStatus::Unknown, None),
        }
    }

    /// Resolve a caller's role policy, falling back to `"anonymous"` if no role is set.
    pub fn lookup_role(&self, role: Option<&str>) -> Option<&RolePolicy> {
        if let Some(raw) = role {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if let Some(exact) = self.roles.get(trimmed) {
                    return Some(exact);
                }
                let lower = trimmed.to_ascii_lowercase();
                for (key, policy) in &self.roles {
                    if key.to_ascii_lowercase() == lower {
                        return Some(policy);
                    }
                }
                return None;
            }
        }
        self.roles
            .get("anonymous")
            .or_else(|| self.roles.get("default"))
    }
}

fn status_precedence(status: RegistryStatus) -> u8 {
    match status {
        RegistryStatus::Blocked => 3,
        RegistryStatus::Unapproved => 2,
        RegistryStatus::Approved => 1,
        RegistryStatus::Unknown => 0,
    }
}

/// Normalize server or tool identifier for case-insensitive matching.
pub fn normalize_identity(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Panic-free, linear-space, non-recursive ASCII/UTF-8 glob matcher supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match a role allow/deny tool pattern against `(server_identity, tool_name)`.
///
/// Supported forms:
/// - `"*"` or `"*:*"`: matches any server and any tool.
/// - `"<server_glob>:<tool_glob>"`: splits on the LAST `:` so `host:port:tool` works.
/// - `"<tool_glob>"`: matches the tool name on any server.
pub fn matches_tool_pattern(pattern: &str, server_identity: &str, tool_name: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || pat == "*:*" {
        return true;
    }
    if let Some((server_pat, tool_pat)) = pat.rsplit_once(':') {
        let srv_ok = glob_match(server_pat.trim(), server_identity.trim());
        let tool_ok = glob_match(tool_pat.trim(), tool_name.trim());
        srv_ok && tool_ok
    } else {
        glob_match(pat, tool_name.trim())
    }
}
