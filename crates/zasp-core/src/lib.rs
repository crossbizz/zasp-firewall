#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod config;
pub mod detectors;
pub mod engine;
pub mod event;
pub mod guardrails;
pub mod hash;
pub mod ingress;
pub mod input;
pub mod ip_classify;
pub mod matcher;
pub mod mcp;
pub mod ml_policy;
pub mod policy_toml;
pub mod remote_config;
pub mod shell_lexer;
pub mod sink;
pub mod sql_lexer;
pub mod toml_parser;
pub mod verdict;

pub use config::{Config, ConfigError, FailureMode, ReportingMode, RuleMode};
pub use detectors::tenant_idor::{
    ProtectedTable, TenantIdorCheckRequest, TenantIdorConfig, RULE_TENANT_IDOR,
};
pub use engine::{CheckRequest, Engine, SinkKind};
pub use event::{
    AiInfo, Event, EventBatch, EventBuffer, EventCategory, McpInfo, Severity, SinkInfo, WaveInfo,
};
pub use guardrails::{ScanDirection, ScanTextRequest, StreamChunkResult, StreamScanner};
pub use ingress::{
    attack_wave::{
        AttackWaveConfig, AttackWaveDecision, AttackWaveHitRequest, AttackWaveState,
        RULE_ATTACK_WAVE,
    },
    rate_limit::{
        RateLimitCheckRequest, RateLimitKey, RateLimitRule, RateLimitVerdict, RateLimiterState,
        RULE_RATE_LIMIT,
    },
    IngressCheckRequest, IngressConfig, RULE_BLOCKED_BOT, RULE_BLOCKED_IP, RULE_BLOCKED_USER,
};
pub use input::{InputEntry, InputSet, InputSource};
pub use mcp::{
    McpConfig, McpEvaluationOutcome, McpListToolsOutcome, McpToolListDecision, McpToolListItem,
    McpToolListRequest, McpToolRequest, RegistryEntry, RegistryStatus, RolePolicy, ToolRiskClass,
    UnapprovedServerPolicy,
};
pub use ml_policy::{
    MlScoreRequest, DEFAULT_ML_INJECTION_THRESHOLD_BPS, ML_PROMPT_INJECTION_RULE_ID,
};
pub use policy_toml::{
    parse_policy_toml, parse_policy_toml_with_fallback_mode, validate_policy_toml, PolicyError,
};
pub use remote_config::{parse_remote_config_json, validate_remote_config_json};
pub use verdict::{Action, InputMatchRef, Verdict};

/// Semantic version of `zasp-core`.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Return the version string of `zasp-core`.
pub fn core_version() -> &'static str {
    CORE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_version_is_non_empty() {
        assert!(!core_version().is_empty());
        assert_eq!(core_version(), CORE_VERSION);
    }

    #[test]
    fn default_engine_allows_empty_inputs() {
        let engine = Engine::new();
        let verdict = engine.check(&[], SinkKind::Sql, Some("postgres"), "SELECT 1");
        assert_eq!(verdict, Verdict::allow());
        assert_eq!(verdict.action, Action::Allow);
        assert!(verdict.rule_id.is_none());
    }
}
