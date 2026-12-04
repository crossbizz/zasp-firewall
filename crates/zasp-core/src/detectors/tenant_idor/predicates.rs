//! Conjunctive (`AND`) predicate extraction, placeholder binding resolution, and subquery walker.
//!
//! Guarantees soundness: `OR` takes the intersection of both branches, `NOT` / `!=` / `IS NOT NULL`
//! / `LIKE` never grant tenant scoping, and equijoin edges propagate scoping transitively.

use sqlparser::ast::{
    BinaryOperator, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, InTarget, Query, Value,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MAX_AST_DEPTH: usize = 32;

/// Normalized column reference (`table_or_alias.column` or unqualified `column`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ColRef {
    pub(crate) qualifier: Option<String>,
    pub(crate) column: String,
}

impl ColRef {
    pub(crate) fn qualified(qualifier: impl Into<String>, column: impl Into<String>) -> Self {
        Self {
            qualifier: Some(qualifier.into().to_ascii_lowercase()),
            column: column.into().to_ascii_lowercase(),
        }
    }

    pub(crate) fn unqualified(column: impl Into<String>) -> Self {
        Self {
            qualifier: None,
            column: column.into().to_ascii_lowercase(),
        }
    }
}

/// Positional (`$1` / `?`) and named (`:tenant_id` / `%(tenant_id)s`) parameter bindings.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ParamBindings<'a> {
    pub(crate) positional: Option<&'a [String]>,
    pub(crate) named: Option<&'a BTreeMap<String, String>>,
}

impl<'a> ParamBindings<'a> {
    pub(crate) fn resolve_placeholder(&self, raw: &str) -> Option<&'a str> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix('$')
            .or_else(|| trimmed.strip_prefix('?'))
            .or_else(|| trimmed.strip_prefix(':'))
            .or_else(|| trimmed.strip_prefix('@'))?;

        if let Ok(one_based) = rest.parse::<usize>() {
            if one_based >= 1 {
                return self
                    .positional
                    .and_then(|slice| slice.get(one_based - 1))
                    .map(String::as_str);
            }
            return None;
        }
        if !rest.is_empty() {
            return self.named.and_then(|map| map.get(rest)).map(String::as_str);
        }
        None
    }
}

/// Tenant-scoping facts proven to hold conjunctively for a boolean expression.
#[derive(Debug, Clone, Default)]
pub(crate) struct PredicateScope {
    pub(crate) scoped_cols: BTreeSet<ColRef>,
    pub(crate) equijoins: Vec<(ColRef, ColRef)>,
}

impl PredicateScope {
    pub(crate) fn merge_and(&mut self, other: PredicateScope) {
        self.scoped_cols.extend(other.scoped_cols);
        self.equijoins.extend(other.equijoins);
    }

    /// Propagate tenant scoping transitively across `a.col = b.col` equijoin edges.
    pub(crate) fn close_equijoins(&mut self) {
        if self.equijoins.is_empty() || self.scoped_cols.is_empty() {
            return;
        }
        for _ in 0..16 {
            let mut changed = false;
            for (lhs, rhs) in &self.equijoins {
                let lhs_scoped = self.scoped_cols.contains(lhs);
                let rhs_scoped = self.scoped_cols.contains(rhs);
                if lhs_scoped && !rhs_scoped {
                    self.scoped_cols.insert(rhs.clone());
                    changed = true;
                } else if rhs_scoped && !lhs_scoped {
                    self.scoped_cols.insert(lhs.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
}

fn is_unquoted_positional_ident(ident: &sqlparser::ast::Ident) -> bool {
    ident.quote_style.is_none()
        && ident
            .value
            .strip_prefix('$')
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Extract a column reference from `Expr::Identifier` or `Expr::CompoundIdentifier`.
pub(crate) fn extract_col_ref(expr: &Expr) -> Option<ColRef> {
    match unwrap_parens_and_casts(expr) {
        Expr::Identifier(ident) if !is_unquoted_positional_ident(ident) => {
            Some(ColRef::unqualified(&ident.value))
        }
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let col = parts.last()?.value.clone();
            let qual = parts.get(parts.len().checked_sub(2)?)?.value.clone();
            Some(ColRef::qualified(qual, col))
        }
        Expr::CompoundIdentifier(parts) if parts.len() == 1 => {
            Some(ColRef::unqualified(&parts.first()?.value))
        }
        _ => None,
    }
}

pub(crate) fn unwrap_parens_and_casts(mut expr: &Expr) -> &Expr {
    for _ in 0..16 {
        match expr {
            Expr::Nested(inner) => expr = inner.as_ref(),
            Expr::Cast { expr: inner, .. } => expr = inner.as_ref(),
            _ => break,
        }
    }
    expr
}

/// Return `true` iff `expr` evaluates to `active_tenant` (literal, matching bound param, or an
/// already-scoped correlated outer column reference).
pub(crate) fn expr_matches_active_tenant(
    expr: &Expr,
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
) -> bool {
    let inner = unwrap_parens_and_casts(expr);
    match inner {
        Expr::Value(val_with_span) => match &val_with_span.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => s == active_tenant,
            Value::Number(n, _) => n == active_tenant,
            Value::Placeholder(ph) => params
                .resolve_placeholder(ph)
                .is_some_and(|bound| bound == active_tenant),
            _ => false,
        },
        Expr::TypedString(ts) => match &ts.value.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => s == active_tenant,
            _ => false,
        },
        Expr::Identifier(ident) if is_unquoted_positional_ident(ident) => params
            .resolve_placeholder(&ident.value)
            .is_some_and(|bound| bound == active_tenant),
        _ => {
            if let Some(col) = extract_col_ref(inner) {
                return outer_scoped.contains(&col);
            }
            false
        }
    }
}

/// Compute columns guaranteed to equal `active_tenant` whenever `expr` evaluates to TRUE.
pub(crate) fn extract_guaranteed_scope(
    expr: &Expr,
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> PredicateScope {
    if depth >= MAX_AST_DEPTH {
        return PredicateScope::default();
    }
    match expr {
        Expr::Nested(inner) => {
            extract_guaranteed_scope(inner, active_tenant, params, outer_scoped, depth + 1)
        }
        Expr::BinaryOp { left, op, right } => match op {
            BinaryOperator::And => {
                let mut scope =
                    extract_guaranteed_scope(left, active_tenant, params, outer_scoped, depth + 1);
                let rhs =
                    extract_guaranteed_scope(right, active_tenant, params, outer_scoped, depth + 1);
                scope.merge_and(rhs);
                scope.close_equijoins();
                scope
            }
            BinaryOperator::Or => {
                let mut lhs =
                    extract_guaranteed_scope(left, active_tenant, params, outer_scoped, depth + 1);
                let mut rhs =
                    extract_guaranteed_scope(right, active_tenant, params, outer_scoped, depth + 1);
                lhs.close_equijoins();
                rhs.close_equijoins();
                let inter: BTreeSet<ColRef> = lhs
                    .scoped_cols
                    .intersection(&rhs.scoped_cols)
                    .cloned()
                    .collect();
                PredicateScope {
                    scoped_cols: inter,
                    equijoins: Vec::new(),
                }
            }
            BinaryOperator::Eq => {
                let mut scope = PredicateScope::default();
                let left_col = extract_col_ref(left);
                let right_col = extract_col_ref(right);
                if let Some(col) = &left_col {
                    if expr_matches_active_tenant(right, active_tenant, params, outer_scoped) {
                        scope.scoped_cols.insert(col.clone());
                    }
                }
                if let Some(col) = &right_col {
                    if expr_matches_active_tenant(left, active_tenant, params, outer_scoped) {
                        scope.scoped_cols.insert(col.clone());
                    }
                }
                if let (Some(lc), Some(rc)) = (left_col, right_col) {
                    if lc != rc {
                        scope.equijoins.push((lc, rc));
                    }
                }
                scope
            }
            _ => PredicateScope::default(),
        },
        Expr::In {
            expr: target,
            target: InTarget::List(list),
            negated: false,
            ..
        } => {
            let mut scope = PredicateScope::default();
            if !list.is_empty() {
                if let Some(col) = extract_col_ref(target) {
                    if list.iter().all(|item| {
                        expr_matches_active_tenant(item, active_tenant, params, outer_scoped)
                    }) {
                        scope.scoped_cols.insert(col);
                    }
                }
            }
            scope
        }
        Expr::Between {
            expr: target,
            negated: false,
            low,
            high,
        } => {
            let mut scope = PredicateScope::default();
            if let Some(col) = extract_col_ref(target) {
                if expr_matches_active_tenant(low, active_tenant, params, outer_scoped)
                    && expr_matches_active_tenant(high, active_tenant, params, outer_scoped)
                {
                    scope.scoped_cols.insert(col);
                }
            }
            scope
        }
        _ => PredicateScope::default(),
    }
}

/// Walk an arbitrary SQL expression tree and collect all nested `Query` subqueries.
pub(crate) fn collect_subqueries_in_expr<'a>(
    expr: &'a Expr,
    out: &mut Vec<&'a Query>,
    depth: usize,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    let next = depth + 1;
    match expr {
        Expr::Subquery(q) => out.push(q.as_ref()),
        Expr::Exists { subquery, .. } => out.push(subquery.as_ref()),
        Expr::In {
            expr: lhs, target, ..
        } => {
            collect_subqueries_in_expr(lhs, out, next);
            match target {
                InTarget::Subquery(subquery) => out.push(subquery.as_ref()),
                InTarget::List(list) => {
                    for item in list {
                        collect_subqueries_in_expr(item, out, next);
                    }
                }
                InTarget::Unnest(inner) => collect_subqueries_in_expr(inner, out, next),
                InTarget::Table { .. } => {}
            }
        }
        Expr::BinaryOp { left, right, .. }
        | Expr::AnyOp { left, right, .. }
        | Expr::AllOp { left, right, .. } => {
            collect_subqueries_in_expr(left, out, next);
            collect_subqueries_in_expr(right, out, next);
        }
        Expr::UnaryOp { expr, .. }
        | Expr::Nested(expr)
        | Expr::Cast { expr, .. }
        | Expr::IsNull(expr)
        | Expr::IsNotNull(expr)
        | Expr::IsTrue(expr)
        | Expr::IsFalse(expr) => {
            collect_subqueries_in_expr(expr, out, next);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_subqueries_in_expr(expr, out, next);
            collect_subqueries_in_expr(low, out, next);
            collect_subqueries_in_expr(high, out, next);
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand {
                collect_subqueries_in_expr(op, out, next);
            }
            for when in conditions {
                collect_subqueries_in_expr(&when.condition, out, next);
                collect_subqueries_in_expr(&when.result, out, next);
            }
            if let Some(el) = else_result {
                collect_subqueries_in_expr(el, out, next);
            }
        }
        Expr::Function(func) => {
            if let FunctionArguments::List(arg_list) = &func.args {
                for arg in &arg_list.args {
                    let arg_expr = match arg {
                        FunctionArg::Named { arg, .. }
                        | FunctionArg::ExprNamed { arg, .. }
                        | FunctionArg::Unnamed(arg) => arg,
                    };
                    if let FunctionArgExpr::Expr(e) = arg_expr {
                        collect_subqueries_in_expr(e, out, next);
                    }
                }
            }
        }
        Expr::Tuple(items) => {
            for item in items {
                collect_subqueries_in_expr(item, out, next);
            }
        }
        Expr::Array(arr) => {
            for item in &arr.elem {
                collect_subqueries_in_expr(item, out, next);
            }
        }
        _ => {}
    }
}
