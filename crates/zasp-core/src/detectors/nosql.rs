//! Input-correlated MongoDB / NoSQL query & aggregation pipeline injection detector.
//!
//! Acts ONLY when a captured user input from `InputSet` introduces a MongoDB operator key
//! (`$ne`, `$gt`, `$where`, `$regex`, `$lookup`, `$merge`, `$out`, `$function`, etc.) into a
//! query/update/pipeline document, or injects JavaScript syntax inside a `$where` / `$function` /
//! `$accumulator` string expression. Static application operators and plain scalar values
//! containing `$` (such as `"$100 price"` or `"$HOME"`) are never blocked.

use super::nosql_js::detect_js_injection;
use crate::input::{url_decode, InputEntry, InputSet};
use crate::matcher::{candidate_variants, find_input_matches};
use crate::verdict::InputMatchRef;
use serde_json::Value;
use std::collections::BTreeSet;

/// Rule identifier for NoSQL injection.
pub const RULE_NOSQL_INJECTION: &str = "nosql_injection";

/// MongoDB query, evaluation, JS execution, aggregation, and update operators.
const DANGEROUS_OPERATORS: &[&str] = &[
    "$where",
    "$ne",
    "$gt",
    "$gte",
    "$lt",
    "$lte",
    "$eq",
    "$in",
    "$nin",
    "$regex",
    "$options",
    "$or",
    "$and",
    "$nor",
    "$not",
    "$exists",
    "$type",
    "$expr",
    "$function",
    "$accumulator",
    "$jsonSchema",
    "$mod",
    "$all",
    "$elemMatch",
    "$size",
    "$lookup",
    "$graphLookup",
    "$unionWith",
    "$merge",
    "$out",
    "$facet",
    "$redact",
    "$replaceRoot",
    "$replaceWith",
    "$addFields",
    "$set",
    "$unset",
    "$rename",
    "$inc",
    "$mul",
    "$push",
    "$pull",
    "$pullAll",
    "$addToSet",
    "$pop",
];

fn is_dangerous_operator(key: &str) -> bool {
    key.starts_with('$') && DANGEROUS_OPERATORS.contains(&key)
}

#[derive(Debug)]
struct AnalyzedInput {
    entry_index: usize,
    path_ops: BTreeSet<String>,
    bracket_ops: BTreeSet<String>,
    bare_op: Option<String>,
    parsed_json_ops: Vec<(String, Value)>,
}

/// Analyze a MongoDB/NoSQL serialized query, update, or pipeline document against `inputs`.
pub fn detect_nosql_injection(
    inputs: &InputSet,
    dialect: Option<&str>,
    payload: &str,
) -> Option<InputMatchRef> {
    if inputs.is_empty() || payload.is_empty() {
        return None;
    }

    if dialect.is_some_and(|d| d.eq_ignore_ascii_case("mongodb_js")) {
        return detect_js_injection(inputs, payload);
    }

    // Fast path: a MongoDB JSON query/pipeline without `$` contains no operators.
    if !payload.contains('$') {
        return None;
    }

    let analyzed = analyze_inputs(inputs);

    if let Ok(doc) = serde_json::from_str::<Value>(payload) {
        let mut plain_strings = BTreeSet::new();
        collect_plain_string_values(&doc, &mut plain_strings);

        if let Some(matched) = inspect_json_value(&doc, inputs, &analyzed, &plain_strings) {
            return Some(matched);
        }

        if let Some(matched) = detect_raw_json_concat_breakout(inputs, payload) {
            return Some(matched);
        }

        return None;
    }

    // Non-strict JSON fallback (e.g., JS-style object literal `{password: {$ne: ""}}`).
    detect_raw_json_concat_breakout(inputs, payload)
}

fn analyze_inputs(inputs: &InputSet) -> Vec<AnalyzedInput> {
    let mut out = Vec::with_capacity(inputs.len());
    for (idx, entry) in inputs.entries().iter().enumerate() {
        let mut path_ops = BTreeSet::new();
        extract_ops_from_path(&entry.path, &mut path_ops);

        let mut bracket_ops = BTreeSet::new();
        let mut bare_op: Option<String> = None;
        let mut parsed_json_ops: Vec<(String, Value)> = Vec::new();

        for variant in candidate_variants(&entry.value) {
            let trimmed = variant.trim();
            if trimmed.is_empty() {
                continue;
            }
            if is_dangerous_operator(trimmed) {
                bare_op = Some(trimmed.to_string());
            }
            if trimmed.contains("[$") || trimmed.contains("['$") || trimmed.contains("[\"$") {
                extract_ops_from_path(trimmed, &mut bracket_ops);
            }
            if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
            {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    collect_operator_pairs(&val, &mut parsed_json_ops);
                }
            }
        }

        out.push(AnalyzedInput {
            entry_index: idx,
            path_ops,
            bracket_ops,
            bare_op,
            parsed_json_ops,
        });
    }
    out
}

fn extract_ops_from_path(raw: &str, out: &mut BTreeSet<String>) {
    let decoded = if raw.contains('%') {
        url_decode(raw, false)
    } else {
        raw.to_string()
    };
    for segment in decoded.split(['.', '[', ']', '\'', '"', '=', '&']) {
        let trimmed = segment.trim();
        if is_dangerous_operator(trimmed) {
            out.insert(trimmed.to_string());
        }
    }
}

fn collect_operator_pairs(val: &Value, out: &mut Vec<(String, Value)>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if is_dangerous_operator(k) {
                    out.push((k.clone(), v.clone()));
                }
                collect_operator_pairs(v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_operator_pairs(item, out);
            }
        }
        _ => {}
    }
}

fn collect_plain_string_values(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(k.as_str(), "$where" | "$function" | "$accumulator") {
                    continue;
                }
                collect_plain_string_values(v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_plain_string_values(item, out);
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if is_dangerous_operator(trimmed) {
                out.insert(trimmed.to_string());
            }
        }
        _ => {}
    }
}

fn inspect_json_value(
    val: &Value,
    inputs: &InputSet,
    analyzed: &[AnalyzedInput],
    plain_strings: &BTreeSet<String>,
) -> Option<InputMatchRef> {
    match val {
        Value::Object(map) => {
            for (key, subval) in map {
                if is_dangerous_operator(key) {
                    if let Some(matched) =
                        match_operator_to_input(key, subval, inputs, analyzed, plain_strings)
                    {
                        return Some(matched);
                    }
                }
                if let Some(js_match) = check_embedded_js(key, subval, inputs) {
                    return Some(js_match);
                }
                if let Some(nested) = inspect_json_value(subval, inputs, analyzed, plain_strings) {
                    return Some(nested);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(nested) = inspect_json_value(item, inputs, analyzed, plain_strings) {
                    return Some(nested);
                }
            }
            None
        }
        _ => None,
    }
}

fn match_operator_to_input(
    op_key: &str,
    op_val: &Value,
    inputs: &InputSet,
    analyzed: &[AnalyzedInput],
    plain_strings: &BTreeSet<String>,
) -> Option<InputMatchRef> {
    for item in analyzed {
        let correlated = item.path_ops.contains(op_key)
            || item.bracket_ops.contains(op_key)
            || item
                .parsed_json_ops
                .iter()
                .any(|(k, v)| k == op_key && json_val_matches(op_val, v))
            || (item.bare_op.as_deref() == Some(op_key) && !plain_strings.contains(op_key));

        if correlated {
            return inputs
                .entries()
                .get(item.entry_index)
                .map(entry_to_match_ref);
        }
    }
    None
}

fn json_val_matches(doc_val: &Value, input_val: &Value) -> bool {
    if doc_val == input_val {
        return true;
    }
    match (doc_val, input_val) {
        (Value::Object(dm), Value::Object(im)) => {
            !im.is_empty()
                && im
                    .iter()
                    .all(|(k, iv)| dm.get(k).is_some_and(|dv| json_val_matches(dv, iv)))
        }
        (Value::Array(da), Value::Array(ia)) => {
            !ia.is_empty()
                && ia
                    .iter()
                    .all(|iv| da.iter().any(|dv| json_val_matches(dv, iv)))
        }
        _ => false,
    }
}

fn check_embedded_js(key: &str, val: &Value, inputs: &InputSet) -> Option<InputMatchRef> {
    match (key, val) {
        ("$where", Value::String(js_expr)) => detect_js_injection(inputs, js_expr),
        ("$function", Value::Object(obj)) => obj
            .get("body")
            .and_then(Value::as_str)
            .and_then(|js_expr| detect_js_injection(inputs, js_expr)),
        ("$accumulator", Value::Object(obj)) => {
            for field in ["init", "accumulate", "merge", "finalize"] {
                if let Some(js_expr) = obj.get(field).and_then(Value::as_str) {
                    if let Some(matched) = detect_js_injection(inputs, js_expr) {
                        return Some(matched);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Detect string-concatenation breakouts where an unparsed input introduces `"$op":` in JSON.
fn detect_raw_json_concat_breakout(inputs: &InputSet, payload: &str) -> Option<InputMatchRef> {
    let matches = find_input_matches(inputs, payload);
    for m in matches {
        let Some(span) = payload.get(m.start..m.end) else {
            continue;
        };
        if !span.contains('$') || !span.contains(':') {
            continue;
        }
        // Only trigger when the matched span actually introduces an operator key syntax
        // (`"$op":` or `'$op':` or `{$op:`) outside of a plain JSON string value.
        if contains_operator_key_syntax(span)
            && !is_strictly_inside_json_string(payload, m.start, m.end)
        {
            if let Some(entry) = inputs.entries().get(m.entry_index) {
                return Some(entry_to_match_ref(entry));
            }
        }
    }
    None
}

fn contains_operator_key_syntax(span: &str) -> bool {
    let bytes = span.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if let Some(op) = span.get(start..i) {
                if is_dangerous_operator(op) {
                    let mut j = i;
                    while j < bytes.len()
                        && matches!(bytes[j], b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n')
                    {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b':') {
                        return true;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Return true if `start..end` lies strictly inside one JSON double-quoted string literal.
fn is_strictly_inside_json_string(payload: &str, start: usize, end: usize) -> bool {
    let bytes = payload.as_bytes();
    let mut in_string = false;
    let mut string_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == b'"' {
                if start > string_start && end <= i {
                    return true;
                }
                in_string = false;
            }
        } else if bytes[i] == b'"' {
            in_string = true;
            string_start = i;
        }
        i += 1;
    }
    false
}

fn entry_to_match_ref(entry: &InputEntry) -> InputMatchRef {
    InputMatchRef {
        source: entry.source,
        path: entry.path.clone(),
    }
}
