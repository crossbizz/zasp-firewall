//! Classic sink detection methods on `Engine` (SQL, shell, path, SSRF).

use crate::config::RuleMode;
use crate::engine::Engine;
use crate::event::{Event, EventCategory, InputRef, Severity, SinkInfo};
use crate::guardrails::{ScanDirection, ScanTextRequest};
use crate::input::InputSet;
use crate::sink::{CheckRequest, SinkKind};
use crate::verdict::{Action, InputMatchRef, Verdict};

impl Engine {
    /// Simple sink check helper taking raw string slices.
    pub fn check(
        &self,
        inputs: &[&str],
        sink_kind: SinkKind,
        dialect: Option<&str>,
        payload: &str,
    ) -> Verdict {
        if sink_kind == SinkKind::Llm {
            let direction = ScanDirection::parse(dialect.unwrap_or("input"));
            return self.scan_guardrails(direction, payload);
        }
        if inputs.is_empty() || payload.is_empty() {
            return Verdict::allow();
        }
        let input_set = InputSet::from_raw_values(inputs.iter().copied());
        let req = CheckRequest {
            inputs: &input_set,
            sink_kind,
            sink_package: sink_kind.as_str(),
            sink_operation: "execute",
            dialect,
            payload,
            argv: None,
            resolved_ips: None,
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.check_request(&req)
    }

    /// Convenience helper for argument-vector shell execution checks without a shell.
    pub fn check_shell_argv(&self, inputs: &[&str], argv: &[String], payload: &str) -> Verdict {
        if inputs.is_empty() || (payload.is_empty() && argv.is_empty()) {
            return Verdict::allow();
        }
        let input_set = InputSet::from_raw_values(inputs.iter().copied());
        let joined;
        let effective_payload = if payload.is_empty() {
            joined = argv.join(" ");
            joined.as_str()
        } else {
            payload
        };
        let req = CheckRequest {
            inputs: &input_set,
            sink_kind: SinkKind::Shell,
            sink_package: "shell",
            sink_operation: "exec_argv",
            dialect: Some("argv"),
            payload: effective_payload,
            argv: Some(argv),
            resolved_ips: None,
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.check_request(&req)
    }

    /// Convenience helper for SSRF checks with optional connect-time resolved IPs.
    pub fn check_ssrf(
        &self,
        inputs: &[&str],
        dialect: Option<&str>,
        payload: &str,
        resolved_ips: &[String],
    ) -> Verdict {
        if inputs.is_empty() || payload.is_empty() {
            return Verdict::allow();
        }
        let input_set = InputSet::from_raw_values(inputs.iter().copied());
        let req = CheckRequest {
            inputs: &input_set,
            sink_kind: SinkKind::Ssrf,
            sink_package: "ssrf",
            sink_operation: "connect",
            dialect,
            payload,
            argv: None,
            resolved_ips: if resolved_ips.is_empty() {
                None
            } else {
                Some(resolved_ips)
            },
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.check_request(&req)
    }

    /// Full contextual sink check that evaluates policy and buffers events on detection.
    pub fn check_request(&self, req: &CheckRequest<'_>) -> Verdict {
        if req.sink_kind == SinkKind::Llm {
            let scan_req = ScanTextRequest {
                direction: ScanDirection::parse(req.dialect.unwrap_or("input")),
                text: req.payload,
                sink_package: req.sink_package,
                sink_operation: req.sink_operation,
                provider: None,
                model: None,
                agent_id: None,
                service: req.service,
                request: req.request.clone(),
                actor: req.actor.clone(),
                event_id: req.event_id,
                timestamp: req.timestamp,
            };
            return self.scan_text(&scan_req);
        }
        if req.inputs.is_empty() || req.payload.is_empty() {
            return Verdict::allow();
        }
        let cfg = self.config();
        if cfg.is_kill_switched() || req.payload.len() > cfg.max_payload_scan_bytes {
            return Verdict::allow();
        }

        let detection = self.detect_sink(req);
        let Some((rule_id, category, severity, matched_input)) = detection else {
            return Verdict::allow();
        };

        let route = req.request.as_ref().and_then(|r| r.route.as_deref());
        let method = req.request.as_ref().and_then(|r| r.method.as_deref());
        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
        let mode = cfg.effective_mode_with_method(
            rule_id,
            route,
            method,
            req.service,
            role,
            Some(req.sink_package),
        );

        let (verdict, action) = match mode {
            RuleMode::Off => return Verdict::allow(),
            RuleMode::Monitor => (
                Verdict::monitor(rule_id, matched_input.clone()),
                Action::Monitor,
            ),
            RuleMode::Block | RuleMode::Redact => (
                Verdict::block(rule_id, matched_input.clone()),
                Action::Block,
            ),
        };

        let event_id = match req.event_id {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => self.next_event_id(),
        };
        let at = req
            .timestamp
            .filter(|t| !t.is_empty())
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_string();

        let event = Event::from_detection(
            event_id,
            at.clone(),
            rule_id.to_string(),
            category,
            severity,
            action,
            cfg.version,
            SinkInfo::new(
                req.sink_kind.as_str(),
                req.sink_package,
                req.sink_operation,
                req.dialect,
            ),
            matched_input.as_ref().map(InputRef::from),
            req.payload,
            cfg.reporting.mode,
            req.request.clone(),
            req.actor.clone(),
        );
        self.record_event(event);
        let forwarded_for = req
            .inputs
            .entries()
            .iter()
            .find(|e| e.source == crate::input::InputSource::Header && e.path == "x-forwarded-for")
            .map(|e| e.value.as_str());
        self.correlate_attack_detection(
            &cfg,
            rule_id,
            req.sink_package,
            req.service,
            req.request.as_ref(),
            forwarded_for,
            req.actor.as_ref(),
            &at,
        );
        verdict
    }

    /// Fast boolean pre-check for classic sinks (SQL, Shell without argv, Path, SSRF without
    /// resolved IPs) that avoids allocating request/actor metadata on the common allow path.
    pub fn has_classic_detection(
        &self,
        inputs: &InputSet,
        sink_kind: SinkKind,
        dialect: Option<&str>,
        payload: &str,
    ) -> bool {
        if inputs.is_empty() || payload.is_empty() {
            return false;
        }
        let cfg = self.config();
        if cfg.is_kill_switched() || payload.len() > cfg.max_payload_scan_bytes {
            return false;
        }
        match sink_kind {
            SinkKind::Sql => {
                crate::detectors::sql::detect_sql_injection(inputs, dialect, payload).is_some()
            }
            SinkKind::Shell => {
                crate::detectors::shell::detect_shell_injection(inputs, dialect, payload, None)
                    .is_some()
            }
            SinkKind::Path => {
                crate::detectors::path::detect_path_traversal(inputs, dialect, payload).is_some()
            }
            SinkKind::Ssrf => {
                crate::detectors::ssrf::detect_ssrf(inputs, dialect, payload, None).is_some()
            }
            SinkKind::Nosql => {
                crate::detectors::nosql::detect_nosql_injection(inputs, dialect, payload).is_some()
            }
            SinkKind::Ingress => crate::detectors::prototype_pollution::detect_prototype_pollution(
                inputs, dialect, payload,
            )
            .is_some(),
            SinkKind::Llm | SinkKind::Mcp => false,
        }
    }

    /// Zero-allocation fast pre-check for ingress prototype pollution on raw UTF-8 bytes.
    /// Returns `false` when guaranteed `Allow` (disabled, kill-switched, or no candidate bytes).
    pub fn quick_may_pollute_prototype(&self, dialect: Option<&str>, payload: &[u8]) -> bool {
        let cfg = self.config();
        if cfg.is_kill_switched() || payload.len() > cfg.max_payload_scan_bytes {
            return false;
        }
        crate::detectors::prototype_pollution::quick_may_pollute_prototype_bytes(dialect, payload)
    }

    fn detect_sink(
        &self,
        req: &CheckRequest<'_>,
    ) -> Option<(&'static str, EventCategory, Severity, Option<InputMatchRef>)> {
        match req.sink_kind {
            SinkKind::Sql => {
                crate::detectors::sql::detect_sql_injection(req.inputs, req.dialect, req.payload)
                    .map(|matched| {
                        (
                            crate::detectors::sql::RULE_SQL_INJECTION,
                            EventCategory::Injection,
                            Severity::Critical,
                            Some(matched),
                        )
                    })
            }
            SinkKind::Shell => crate::detectors::shell::detect_shell_injection(
                req.inputs,
                req.dialect,
                req.payload,
                req.argv,
            )
            .map(|matched| {
                (
                    crate::detectors::shell::RULE_SHELL_INJECTION,
                    EventCategory::Injection,
                    Severity::Critical,
                    Some(matched),
                )
            }),
            SinkKind::Path => {
                crate::detectors::path::detect_path_traversal(req.inputs, req.dialect, req.payload)
                    .map(|matched| {
                        (
                            crate::detectors::path::RULE_PATH_TRAVERSAL,
                            EventCategory::PathTraversal,
                            Severity::High,
                            Some(matched),
                        )
                    })
            }
            SinkKind::Ssrf => crate::detectors::ssrf::detect_ssrf(
                req.inputs,
                req.dialect,
                req.payload,
                req.resolved_ips,
            )
            .map(|matched| {
                (
                    crate::detectors::ssrf::RULE_SSRF,
                    EventCategory::Ssrf,
                    Severity::High,
                    Some(matched),
                )
            }),
            SinkKind::Nosql => crate::detectors::nosql::detect_nosql_injection(
                req.inputs,
                req.dialect,
                req.payload,
            )
            .map(|matched| {
                (
                    crate::detectors::nosql::RULE_NOSQL_INJECTION,
                    EventCategory::Injection,
                    Severity::Critical,
                    Some(matched),
                )
            }),
            SinkKind::Ingress => crate::detectors::prototype_pollution::detect_prototype_pollution(
                req.inputs,
                req.dialect,
                req.payload,
            )
            .map(|matched| {
                (
                    crate::detectors::prototype_pollution::RULE_PROTOTYPE_POLLUTION,
                    EventCategory::Injection,
                    Severity::High,
                    Some(matched),
                )
            }),
            SinkKind::Llm | SinkKind::Mcp => None,
        }
    }
}
