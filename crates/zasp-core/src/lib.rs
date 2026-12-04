#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod engine;
pub mod verdict;

pub use engine::{Engine, SinkKind};
pub use verdict::{Action, Verdict};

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
    fn stub_engine_allows_by_default() {
        let engine = Engine::new();
        let verdict = engine.check(
            &["' OR 1=1 --"],
            SinkKind::Sql,
            Some("postgres"),
            "SELECT * FROM users WHERE name = '' OR 1=1 --'",
        );
        assert_eq!(verdict, Verdict::allow());
        assert_eq!(verdict.action, Action::Allow);
        assert!(verdict.rule_id.is_none());
    }
}
