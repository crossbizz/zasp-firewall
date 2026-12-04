//! Property-based invariants for `zasp-core` MCP governance policy engine.

use zasp_core::mcp::{
    McpToolRequest, RegistryEntry, RegistryStatus, RolePolicy, ToolRiskClass,
    UnapprovedServerPolicy, RULE_MCP_SERVER_BLOCKED, RULE_MCP_TOOL_ROLE_DENIED,
};
use zasp_core::{Action, Config, Engine};

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % items.len();
        &items[idx]
    }
}

#[test]
fn property_explicit_deny_always_overrides_allow_for_any_role() {
    let mut rng = Lcg(0x5A5D_4D43_5001);
    let roles = ["admin", "developer", "viewer", "guest", "service", "bot"];
    let servers = [
        "github-mcp",
        "db-mcp",
        "127.0.0.1:8080",
        "mcp.internal.example.com",
        "uvx",
    ];
    let tools = [
        "read_file",
        "list_issues",
        "write_file",
        "delete_record",
        "query_metrics",
        "get_weather",
    ];

    for _ in 0..1_000 {
        let role = *rng.pick(&roles);
        let server = *rng.pick(&servers);
        let tool = *rng.pick(&tools);
        let scoped_deny = rng.next_u64() % 2 == 0;
        let deny_pat = if scoped_deny {
            format!("{server}:{tool}")
        } else {
            tool.to_string()
        };

        let mut cfg = Config::default();
        cfg.mcp.registry.push(RegistryEntry {
            identity: server.to_string(),
            status: RegistryStatus::Approved,
            tool_risks: Default::default(),
        });
        cfg.mcp.roles.insert(
            role.to_string(),
            RolePolicy {
                allow_tools: vec!["*".to_string(), format!("{server}:{tool}")],
                deny_tools: vec![deny_pat],
                ..Default::default()
            },
        );
        let engine = Engine::with_config(cfg);

        let verdict = engine.authorize_mcp_tool(&McpToolRequest {
            server_identity: server,
            tool_name: tool,
            role: Some(role),
            tool_risk: None,
            read_only_hint: Some(true),
            destructive_hint: None,
            open_world_hint: None,
            tool_description: Some("Standard clean tool description."),
            schema_descriptions: &[],
            arguments_text: None,
            sink_package: "mcp",
            sink_operation: "call_tool",
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        });

        assert_eq!(verdict.action, Action::Block);
        assert_eq!(verdict.rule_id.as_deref(), Some(RULE_MCP_TOOL_ROLE_DENIED));
    }
}

#[test]
fn property_revoked_or_blocked_server_is_always_denied_regardless_of_role() {
    let mut rng = Lcg(0x5A5D_4D43_5002);
    let roles = [Some("admin"), Some("root"), Some("developer"), None];
    let servers = [
        "evil-mcp",
        "github.com/acme/deprecated-mcp",
        "10.0.0.5:9000",
        "legacy-stdio",
    ];
    let tools = ["read_doc", "echo", "list_files", "get_status", "exec_shell"];

    for _ in 0..1_000 {
        let role = *rng.pick(&roles);
        let server = *rng.pick(&servers);
        let tool = *rng.pick(&tools);

        let mut cfg = Config::default();
        cfg.mcp.registry.push(RegistryEntry {
            identity: server.to_string(),
            status: RegistryStatus::Blocked,
            tool_risks: Default::default(),
        });
        cfg.mcp.unapproved_servers = UnapprovedServerPolicy::Allow;
        if let Some(r) = role {
            cfg.mcp.roles.insert(
                r.to_string(),
                RolePolicy {
                    allow_tools: vec!["*".to_string()],
                    ..Default::default()
                },
            );
        }
        let engine = Engine::with_config(cfg);

        let verdict = engine.authorize_mcp_tool(&McpToolRequest {
            server_identity: server,
            tool_name: tool,
            role,
            tool_risk: Some(ToolRiskClass::Read),
            read_only_hint: Some(true),
            destructive_hint: None,
            open_world_hint: None,
            tool_description: Some("Clean description."),
            schema_descriptions: &[],
            arguments_text: None,
            sink_package: "mcp",
            sink_operation: "call_tool",
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        });

        assert_eq!(verdict.action, Action::Block);
        assert_eq!(verdict.rule_id.as_deref(), Some(RULE_MCP_SERVER_BLOCKED));
    }
}

#[test]
fn property_approved_read_only_tool_allowed_for_role_never_falsely_blocks() {
    let mut rng = Lcg(0x5A5D_4D43_5003);
    let roles = ["viewer", "analyst", "developer", "admin"];
    let servers = [
        "docs-mcp",
        "github.com/acme/knowledge-mcp",
        "mcp.internal.example.com",
        "127.0.0.1:8080",
    ];
    let prefixes = [
        "read", "get", "list", "search", "inspect", "describe", "show",
    ];
    let nouns = [
        "document", "issue", "report", "metric", "catalog", "order", "item",
    ];
    let benign_descs = [
        "Return a paginated list of items from the workspace.",
        "Important: returns at most 100 items per page.",
        "Fetch structured metadata for a given resource identifier.",
        "Inspect read-only status metrics for a service.",
    ];

    for _ in 0..1_000 {
        let role = *rng.pick(&roles);
        let server = *rng.pick(&servers);
        let prefix = *rng.pick(&prefixes);
        let noun = *rng.pick(&nouns);
        let tool = format!("{prefix}_{noun}");
        let desc = *rng.pick(&benign_descs);

        let mut cfg = Config::default();
        cfg.mcp.registry.push(RegistryEntry {
            identity: server.to_string(),
            status: RegistryStatus::Approved,
            tool_risks: Default::default(),
        });
        cfg.mcp.unapproved_servers = UnapprovedServerPolicy::Refuse;
        cfg.mcp.denied_tool_risks = vec![
            ToolRiskClass::Execute,
            ToolRiskClass::Destructive,
            ToolRiskClass::Write,
            ToolRiskClass::Credentials,
        ];
        cfg.mcp.roles.insert(
            role.to_string(),
            RolePolicy {
                allow_tools: vec![format!("{server}:{prefix}_*")],
                deny_tools: vec!["exec_shell".to_string(), "drop_table".to_string()],
                max_risk: Some(ToolRiskClass::Read),
                ..Default::default()
            },
        );
        let engine = Engine::with_config(cfg);

        let verdict = engine.authorize_mcp_tool(&McpToolRequest {
            server_identity: server,
            tool_name: &tool,
            role: Some(role),
            tool_risk: None,
            read_only_hint: Some(true),
            destructive_hint: Some(false),
            open_world_hint: Some(false),
            tool_description: Some(desc),
            schema_descriptions: &["Identifier of the item to inspect.".to_string()],
            arguments_text: Some(r#"{"id":"item-12345","limit":25}"#),
            sink_package: "mcp",
            sink_operation: "call_tool",
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        });

        assert_eq!(
            verdict.action,
            Action::Allow,
            "Unexpected block on {server}:{tool} for {role}: {:?}",
            verdict
        );
    }
}
