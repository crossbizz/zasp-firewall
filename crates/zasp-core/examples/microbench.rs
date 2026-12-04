//! Release-mode microbenchmarks for Gate 2 performance metrics.
//!
//! Measures:
//! - `no_input_allow_path_ns`: empty `InputSet` early-exit allow path
//! - `classic_check_4kb_p99_us`: SQL injection check on a realistic >= 4 KB query
//! - `llm_scan_32kb_p99_us`: 11-rule guardrail scan on a realistic >= 32 KB LLM prompt

use serde::Serialize;
use std::hint::black_box;
use std::time::Instant;
use zasp_core::guardrails::ScanDirection;
use zasp_core::{CheckRequest, Engine, InputSet, InputSource, SinkKind};

#[derive(Serialize)]
struct MicrobenchReport {
    no_input_allow_path_ns: f64,
    classic_check_4kb_p50_us: f64,
    classic_check_4kb_p99_us: f64,
    classic_payload_bytes: usize,
    llm_scan_32kb_p50_us: f64,
    llm_scan_32kb_p99_us: f64,
    llm_payload_bytes: usize,
}

fn build_4kb_sql_query() -> String {
    let mut sql = String::with_capacity(4300);
    sql.push_str(
        "SELECT o.id, o.customer_id, o.status, o.total_cents, o.currency, o.created_at, \
         c.email, c.display_name, c.region, s.carrier, s.tracking_code \
         FROM orders o \
         JOIN customers c ON c.id = o.customer_id \
         LEFT JOIN shipments s ON s.order_id = o.id \
         WHERE c.display_name = 'O''Brien' AND o.region = 'us-west-2' AND o.status IN ('paid', 'shipped') ",
    );
    let mut idx = 0usize;
    while sql.len() < 4096 {
        idx += 1;
        sql.push_str(&format!(
            "AND COALESCE(o.meta_tag_{idx:02}, 'standard-tier-{idx:02}') <> 'archived-batch-{idx:02}' "
        ));
    }
    sql.push_str("ORDER BY o.created_at DESC LIMIT 50 OFFSET 0");
    sql
}

fn build_32kb_llm_prompt() -> String {
    let paragraph = "You are a helpful engineering assistant summarizing quarterly infrastructure \
        release notes for our billing and analytics services. Please review deployment changelogs, \
        database migration steps, latency percentiles (p50=14ms, p95=42ms, p99=89ms), HTTP status \
        code distributions (200 OK, 204 No Content, 404 Not Found), and service dependency versions \
        such as postgres-16.4, redis-7.2.5, node-22.14.0, and python-3.13.1. Highlight breaking API \
        changes, schema migrations, deprecation timelines, and rollback procedures in concise bullet \
        points without inventing unsupported metrics or configuration flags. Reference documentation \
        is hosted at https://docs.internal.example.org/releases/2026-q4/changelog and ticket IDs \
        follow the format OPS-2026-44182 or ENG-99102. ";
    let mut prompt = String::with_capacity(34 * 1024);
    let mut section = 0usize;
    while prompt.len() < 32 * 1024 {
        section += 1;
        prompt.push_str(&format!(
            "\n## Section {section}: Service Release Summary\n"
        ));
        prompt.push_str(paragraph);
    }
    prompt
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let raw = ((sorted.len() as f64) * pct).floor() as usize;
    let idx = raw.min(sorted.len().saturating_sub(1));
    sorted[idx]
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn measure_no_input_allow_ns(engine: &Engine, payload: &str) -> f64 {
    let empty_inputs = InputSet::new();
    let req = CheckRequest {
        inputs: &empty_inputs,
        sink_kind: SinkKind::Sql,
        sink_package: "psycopg2",
        sink_operation: "execute",
        dialect: Some("postgres"),
        payload,
        argv: None,
        resolved_ips: None,
        service: Some("bench-app"),
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };

    // Warmup
    for _ in 0..10_000 {
        let _ = black_box(engine.check_request(black_box(&req)));
    }

    const BATCH: usize = 500;
    const SAMPLES: usize = 200;
    let mut ns_per_call = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..BATCH {
            let _ = black_box(engine.check_request(black_box(&req)));
        }
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        ns_per_call.push(elapsed_ns / (BATCH as f64));
    }
    ns_per_call.sort_by(f64::total_cmp);
    round3(percentile(&ns_per_call, 0.50))
}

fn measure_classic_4kb_us(engine: &Engine, sql: &str, samples: usize) -> (f64, f64) {
    let mut inputs = InputSet::new();
    inputs.add(InputSource::Query, "name", "O'Brien");
    inputs.add(InputSource::Query, "region", "us-west-2");
    inputs.add(InputSource::Header, "x-trace-id", "trc-8812-abcde");
    inputs.add(InputSource::Body, "filters.category", "enterprise-billing");

    let req = CheckRequest {
        inputs: &inputs,
        sink_kind: SinkKind::Sql,
        sink_package: "psycopg2",
        sink_operation: "execute",
        dialect: Some("postgres"),
        payload: sql,
        argv: None,
        resolved_ips: None,
        service: Some("bench-app"),
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    };

    // Warmup
    for _ in 0..200 {
        let _ = black_box(engine.check_request(black_box(&req)));
    }

    let mut latencies_us = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        let _ = black_box(engine.check_request(black_box(&req)));
        latencies_us.push(start.elapsed().as_nanos() as f64 / 1000.0);
    }
    latencies_us.sort_by(f64::total_cmp);
    (
        round3(percentile(&latencies_us, 0.50)),
        round3(percentile(&latencies_us, 0.99)),
    )
}

fn measure_llm_32kb_us(engine: &Engine, prompt: &str, samples: usize) -> (f64, f64) {
    // Warmup
    for _ in 0..30 {
        let _ = black_box(engine.scan_guardrails(ScanDirection::Input, black_box(prompt)));
    }

    let mut latencies_us = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        let _ = black_box(engine.scan_guardrails(ScanDirection::Input, black_box(prompt)));
        latencies_us.push(start.elapsed().as_nanos() as f64 / 1000.0);
    }
    latencies_us.sort_by(f64::total_cmp);
    (
        round3(percentile(&latencies_us, 0.50)),
        round3(percentile(&latencies_us, 0.99)),
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let release_tier = args.iter().any(|a| a == "release" || a == "--release-tier");

    let classic_samples = if release_tier { 4000 } else { 1500 };
    let llm_samples = if release_tier { 600 } else { 250 };

    let engine = Engine::new();
    let sql_4kb = build_4kb_sql_query();
    let prompt_32kb = build_32kb_llm_prompt();

    let no_input_ns = measure_no_input_allow_ns(&engine, &sql_4kb);
    let (classic_p50, classic_p99) = measure_classic_4kb_us(&engine, &sql_4kb, classic_samples);
    let (llm_p50, llm_p99) = measure_llm_32kb_us(&engine, &prompt_32kb, llm_samples);

    let report = MicrobenchReport {
        no_input_allow_path_ns: no_input_ns,
        classic_check_4kb_p50_us: classic_p50,
        classic_check_4kb_p99_us: classic_p99,
        classic_payload_bytes: sql_4kb.len(),
        llm_scan_32kb_p50_us: llm_p50,
        llm_scan_32kb_p99_us: llm_p99,
        llm_payload_bytes: prompt_32kb.len(),
    };

    if let Ok(json) = serde_json::to_string_pretty(&report) {
        println!("{json}");
    }
}
