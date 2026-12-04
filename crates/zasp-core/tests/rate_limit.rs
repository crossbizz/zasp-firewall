//! Unit, concurrency, bounded-memory, and TOML validation tests for Task 8.4 rate limiting.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use zasp_core::event::{ActorInfo, EventCategory, RequestInfo};
use zasp_core::ingress::rate_limit::{RateLimitCheckRequest, RateLimiterState, RULE_RATE_LIMIT};
use zasp_core::policy_toml::parse_policy_toml;
use zasp_core::{Action, Config, Engine};

fn eval_rl(
    engine: &Engine,
    route: &str,
    method: &str,
    client_ip: Option<&str>,
    user_id: Option<&str>,
    now_ms: u64,
    user_only: bool,
) -> zasp_core::ingress::rate_limit::RateLimitVerdict {
    engine.check_rate_limit(&RateLimitCheckRequest {
        route,
        method,
        client_ip,
        forwarded_for: None,
        user_id,
        now_ms,
        user_only,
        service: Some("api"),
        sink_package: "test",
        request: Some(RequestInfo {
            id: Some("req-rl-1".to_string()),
            method: Some(method.to_string()),
            route: Some(route.to_string()),
            client_ip: client_ip.map(str::to_string),
            user_agent: None,
        }),
        actor: user_id.map(|uid| ActorInfo {
            user_id: Some(uid.to_string()),
            ..ActorInfo::default()
        }),
        event_id: String::new(),
        timestamp: "2026-12-04T00:00:00Z".to_string(),
    })
}

#[test]
fn default_config_has_no_rate_limits() {
    let engine = Engine::with_config(Config::default());
    assert!(!engine.has_rate_limits());
    let v = eval_rl(
        &engine,
        "/api/login",
        "POST",
        Some("198.51.100.1"),
        None,
        1_000,
        false,
    );
    assert_eq!(v.action, Action::Allow);
}

#[test]
fn concurrent_burst_enforces_exact_limit_across_threads() -> Result<(), String> {
    let toml = r#"
[firewall]
mode = "block"

[[rate_limits]]
route = "/api/login"
method = "POST"
key = "ip"
max_requests = 100
window_secs = 60
"#;
    let engine = Arc::new(Engine::with_config(
        parse_policy_toml(toml).map_err(|e| e.to_string())?,
    ));
    assert!(engine.has_rate_limits());

    let allowed = Arc::new(AtomicUsize::new(0));
    let blocked = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();

    for _ in 0..10 {
        let eng = Arc::clone(&engine);
        let ok_cnt = Arc::clone(&allowed);
        let blk_cnt = Arc::clone(&blocked);
        handles.push(thread::spawn(move || {
            for i in 0..20_u64 {
                let v = eval_rl(
                    &eng,
                    "/api/login",
                    "POST",
                    Some("203.0.113.10"),
                    None,
                    10_000 + i,
                    false,
                );
                match v.action {
                    Action::Allow => {
                        ok_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    Action::Block => {
                        assert_eq!(v.rule_id.as_deref(), Some(RULE_RATE_LIMIT));
                        assert!(v.retry_after_secs.unwrap_or(0) >= 1);
                        blk_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    other => {
                        assert_eq!(other, Action::Block);
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().map_err(|_| "thread panicked".to_string())?;
    }

    assert_eq!(allowed.load(Ordering::Relaxed), 100);
    assert_eq!(blocked.load(Ordering::Relaxed), 100);

    // Different IP on same route gets full quota unaffected.
    let other_ip = eval_rl(
        &engine,
        "/api/login",
        "POST",
        Some("203.0.113.11"),
        None,
        10_050,
        false,
    );
    assert_eq!(other_ip.action, Action::Allow);

    // Different HTTP method on same route is unaffected.
    let get_req = eval_rl(
        &engine,
        "/api/login",
        "GET",
        Some("203.0.113.10"),
        None,
        10_050,
        false,
    );
    assert_eq!(get_req.action, Action::Allow);

    // Advancing past window_secs resets quota cleanly.
    let reset_req = eval_rl(
        &engine,
        "/api/login",
        "POST",
        Some("203.0.113.10"),
        None,
        71_000,
        false,
    );
    assert_eq!(reset_req.action, Action::Allow);

    let batch = engine.drain_event_batch("inst-1", 10);
    assert!(!batch.events.is_empty());
    assert_eq!(batch.events[0].rule_id, RULE_RATE_LIMIT);
    assert_eq!(batch.events[0].category, EventCategory::Ingress);
    assert!(batch.events[0].evidence.is_none());
    Ok(())
}

#[test]
fn wildcard_route_user_key_isolation_and_monitor_mode() -> Result<(), String> {
    let toml = r#"
[[rate_limits]]
route = "/api/orders/*"
key = "user"
max_requests = 2
window_secs = 30

[[rate_limits]]
route = "/api/monitor"
key = "ip"
max_requests = 1
window_secs = 60
mode = "monitor"
"#;
    let engine = Engine::with_config(parse_policy_toml(toml).map_err(|e| e.to_string())?);

    // User A hits limit on /api/orders/123 & /api/orders/456.
    assert_eq!(
        eval_rl(
            &engine,
            "/api/orders/123",
            "GET",
            Some("1.2.3.4"),
            Some("alice"),
            1_000,
            true
        )
        .action,
        Action::Allow
    );
    assert_eq!(
        eval_rl(
            &engine,
            "/api/orders/456",
            "GET",
            Some("1.2.3.4"),
            Some("alice"),
            1_001,
            true
        )
        .action,
        Action::Allow
    );
    assert_eq!(
        eval_rl(
            &engine,
            "/api/orders/789",
            "GET",
            Some("1.2.3.4"),
            Some("alice"),
            1_002,
            true
        )
        .action,
        Action::Block
    );

    // Non-matching prefix `/api/orders2` is NOT matched by `/api/orders/*`.
    assert_eq!(
        eval_rl(
            &engine,
            "/api/orders2",
            "GET",
            Some("1.2.3.4"),
            Some("alice"),
            1_003,
            true
        )
        .action,
        Action::Allow
    );

    // User B is unaffected on `/api/orders/*`.
    assert_eq!(
        eval_rl(
            &engine,
            "/api/orders/123",
            "GET",
            Some("1.2.3.4"),
            Some("bob"),
            1_004,
            true
        )
        .action,
        Action::Allow
    );

    // Monitor mode emits event without blocking.
    assert_eq!(
        eval_rl(
            &engine,
            "/api/monitor",
            "GET",
            Some("198.51.100.5"),
            None,
            2_000,
            false
        )
        .action,
        Action::Allow
    );
    let mon = eval_rl(
        &engine,
        "/api/monitor",
        "GET",
        Some("198.51.100.5"),
        None,
        2_001,
        false,
    );
    assert_eq!(mon.action, Action::Monitor);
    assert_eq!(mon.rule_id.as_deref(), Some(RULE_RATE_LIMIT));
    Ok(())
}

#[test]
fn bounded_memory_eviction_caps_bucket_count() {
    let mut state = RateLimiterState::with_max_buckets(64);
    for i in 0..500_u32 {
        let key = format!("0:ip:10.0.{}.{}", i / 256, i % 256);
        let _ = state.check_and_increment(&key, 10, 60_000, 1_000 + u64::from(i));
        assert!(state.bucket_count() <= 64);
    }
    assert_eq!(state.bucket_count(), 64);
}

#[test]
fn policy_toml_rejects_invalid_rate_limit_rules() {
    for bad in [
        "[[rate_limits]]\nroute = \"\"\nmax_requests = 10\nwindow_secs = 60\n",
        "[[rate_limits]]\nroute = \"/api\"\nmax_requests = 0\nwindow_secs = 60\n",
        "[[rate_limits]]\nroute = \"/api\"\nmax_requests = 10\nwindow_secs = 0\n",
        "[[rate_limits]]\nroute = \"/api\"\nkey = \"cookie\"\nmax_requests = 10\nwindow_secs = 60\n",
        "[[rate_limits]]\nroute = \"/api\"\nmode = \"redact\"\nmax_requests = 10\nwindow_secs = 60\n",
        "[[rate_limits]]\nroute = \"/api\"\nmax_requests = 10\nwindow_secs = 60\nunknown = 1\n",
    ] {
        assert!(
            parse_policy_toml(bad).is_err(),
            "expected invalid rate_limits TOML to fail: {bad}"
        );
    }
}
