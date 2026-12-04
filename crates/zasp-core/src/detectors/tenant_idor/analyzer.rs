//! AST-based tenant isolation analyzer for SELECT, JOINs, CTEs, subqueries, and UNION queries.
//!
//! Delegates UPDATE, DELETE, and INSERT analysis to `dml.rs`. Zero panics, zero I/O, WASM-safe.

use crate::detectors::tenant_idor::dml::{delete_has_idor, insert_has_idor, update_has_idor};
use crate::detectors::tenant_idor::predicates::{
    collect_subqueries_in_expr, extract_guaranteed_scope, ColRef, ParamBindings, PredicateScope,
    MAX_AST_DEPTH,
};
use crate::detectors::tenant_idor::ProtectedTable;
use sqlparser::ast::{
    Expr, JoinConstraint, JoinOperator, ObjectName, Query, Select, SelectItem, SetExpr, Statement,
    TableFactor, TableWithJoins,
};
use std::collections::BTreeSet;

/// Reference to a protected table instance inside a single SQL clause.
#[derive(Debug, Clone)]
pub(crate) struct ProtectedRef {
    pub(crate) qualifier: String,
    pub(crate) tenant_column: String,
    /// Optional join-level predicate scope that validly restricts this table.
    pub(crate) on_scope: Option<PredicateScope>,
}

/// Analyze a parsed SQL `Statement`; returns `true` if a tenant IDOR violation is detected.
pub(crate) fn statement_has_tenant_idor(
    stmt: &Statement,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
) -> bool {
    let empty_outer = BTreeSet::new();
    match stmt {
        Statement::Query(query) => {
            query_has_idor(query, protected, active_tenant, params, &empty_outer, 0)
        }
        Statement::Update(update) => {
            update_has_idor(update, protected, active_tenant, params, &empty_outer, 0)
        }
        Statement::Delete(delete) => {
            delete_has_idor(delete, protected, active_tenant, params, &empty_outer, 0)
        }
        Statement::Insert(insert) => {
            insert_has_idor(insert, protected, active_tenant, params, &empty_outer, 0)
        }
        _ => false,
    }
}

pub(crate) fn query_has_idor(
    query: &Query,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    if depth >= MAX_AST_DEPTH {
        return false;
    }
    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            if query_has_idor(
                &cte.query,
                protected,
                active_tenant,
                params,
                outer_scoped,
                depth + 1,
            ) {
                return true;
            }
        }
    }
    set_expr_has_idor(
        query.body.as_ref(),
        protected,
        active_tenant,
        params,
        outer_scoped,
        depth + 1,
    )
}

fn set_expr_has_idor(
    body: &SetExpr,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    if depth >= MAX_AST_DEPTH {
        return false;
    }
    match body {
        SetExpr::Select(select) => select_has_idor(
            select,
            protected,
            active_tenant,
            params,
            outer_scoped,
            depth,
        ),
        SetExpr::Query(q) => {
            query_has_idor(q, protected, active_tenant, params, outer_scoped, depth + 1)
        }
        SetExpr::SetOperation { left, right, .. } => {
            set_expr_has_idor(
                left,
                protected,
                active_tenant,
                params,
                outer_scoped,
                depth + 1,
            ) || set_expr_has_idor(
                right,
                protected,
                active_tenant,
                params,
                outer_scoped,
                depth + 1,
            )
        }
        SetExpr::Values(values) => {
            let mut subqueries = Vec::new();
            for row in &values.rows {
                for expr in &row.content {
                    collect_subqueries_in_expr(expr, &mut subqueries, 0);
                }
            }
            subqueries.into_iter().any(|sq| {
                query_has_idor(
                    sq,
                    protected,
                    active_tenant,
                    params,
                    outer_scoped,
                    depth + 1,
                )
            })
        }
        _ => false,
    }
}

fn select_has_idor(
    select: &Select,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    let mut protected_refs: Vec<ProtectedRef> = Vec::new();
    let mut inner_join_scope = PredicateScope::default();
    let mut subqueries: Vec<&Query> = Vec::new();
    let mut total_tables = 0_usize;

    for twj in &select.from {
        if collect_table_with_joins(
            twj,
            protected,
            active_tenant,
            params,
            outer_scoped,
            &mut protected_refs,
            &mut inner_join_scope,
            &mut subqueries,
            &mut total_tables,
            depth + 1,
        ) {
            return true;
        }
    }

    let where_scope = select
        .selection
        .as_ref()
        .map(|expr| {
            collect_subqueries_in_expr(expr, &mut subqueries, 0);
            extract_guaranteed_scope(expr, active_tenant, params, outer_scoped, 0)
        })
        .unwrap_or_default();

    let mut combined_scope = where_scope;
    combined_scope.merge_and(inner_join_scope);
    combined_scope.close_equijoins();

    let allow_unqualified = total_tables <= 1 || protected_refs.len() == 1;
    for pref in &protected_refs {
        if !is_protected_ref_scoped(pref, &combined_scope, allow_unqualified) {
            return true;
        }
    }

    let mut next_outer = outer_scoped.clone();
    for pref in &protected_refs {
        next_outer.insert(ColRef::qualified(&pref.qualifier, &pref.tenant_column));
    }
    for col in &combined_scope.scoped_cols {
        if col.qualifier.is_some() {
            next_outer.insert(col.clone());
        }
    }

    for item in &select.projection {
        match item {
            SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                collect_subqueries_in_expr(e, &mut subqueries, 0);
            }
            _ => {}
        }
    }
    if let Some(having) = &select.having {
        collect_subqueries_in_expr(having, &mut subqueries, 0);
    }
    if let Some(qualify) = &select.qualify {
        collect_subqueries_in_expr(qualify, &mut subqueries, 0);
    }

    subqueries
        .into_iter()
        .any(|sq| query_has_idor(sq, protected, active_tenant, params, &next_outer, depth + 1))
}

pub(crate) fn is_protected_ref_scoped(
    pref: &ProtectedRef,
    combined_scope: &PredicateScope,
    allow_unqualified: bool,
) -> bool {
    let qualified = ColRef::qualified(&pref.qualifier, &pref.tenant_column);
    let unqualified = ColRef::unqualified(&pref.tenant_column);

    if combined_scope.scoped_cols.contains(&qualified) {
        return true;
    }
    if allow_unqualified && combined_scope.scoped_cols.contains(&unqualified) {
        return true;
    }
    if let Some(on_scope) = &pref.on_scope {
        let mut merged = combined_scope.clone();
        merged.merge_and(on_scope.clone());
        merged.close_equijoins();
        if merged.scoped_cols.contains(&qualified) {
            return true;
        }
        if allow_unqualified && merged.scoped_cols.contains(&unqualified) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_table_with_joins<'a>(
    twj: &'a TableWithJoins,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    out_refs: &mut Vec<ProtectedRef>,
    inner_join_scope: &mut PredicateScope,
    subqueries: &mut Vec<&'a Query>,
    total_tables: &mut usize,
    depth: usize,
) -> bool {
    let left_start = out_refs.len();
    if collect_table_factor(
        &twj.relation,
        protected,
        active_tenant,
        params,
        outer_scoped,
        out_refs,
        inner_join_scope,
        subqueries,
        total_tables,
        depth,
    ) {
        return true;
    }

    for join in &twj.joins {
        let on_expr = extract_join_on(&join.join_operator);
        if let Some(expr) = on_expr {
            collect_subqueries_in_expr(expr, subqueries, 0);
        }
        let on_scope = on_expr
            .map(|e| extract_guaranteed_scope(e, active_tenant, params, outer_scoped, 0))
            .unwrap_or_default();

        let right_start = out_refs.len();
        if collect_table_factor(
            &join.relation,
            protected,
            active_tenant,
            params,
            outer_scoped,
            out_refs,
            inner_join_scope,
            subqueries,
            total_tables,
            depth,
        ) {
            return true;
        }

        match &join.join_operator {
            JoinOperator::Join(_)
            | JoinOperator::Inner(_)
            | JoinOperator::Semi(_)
            | JoinOperator::LeftSemi(_) => {
                inner_join_scope.merge_and(on_scope);
            }
            JoinOperator::Left(_) | JoinOperator::LeftOuter(_) => {
                for pref in out_refs.iter_mut().skip(right_start) {
                    let existing = pref.on_scope.get_or_insert_with(PredicateScope::default);
                    existing.merge_and(on_scope.clone());
                }
            }
            JoinOperator::Right(_) | JoinOperator::RightOuter(_) => {
                for pref in out_refs.iter_mut().take(right_start).skip(left_start) {
                    let existing = pref.on_scope.get_or_insert_with(PredicateScope::default);
                    existing.merge_and(on_scope.clone());
                }
            }
            _ => {}
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn collect_table_factor<'a>(
    factor: &'a TableFactor,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    out_refs: &mut Vec<ProtectedRef>,
    inner_join_scope: &mut PredicateScope,
    subqueries: &mut Vec<&'a Query>,
    total_tables: &mut usize,
    depth: usize,
) -> bool {
    if depth >= MAX_AST_DEPTH {
        return false;
    }
    match factor {
        TableFactor::Table { name, alias, .. } => {
            *total_tables = total_tables.saturating_add(1);
            if let Some(pt) = find_protected_table(name, protected) {
                let qualifier = alias
                    .as_ref()
                    .map(|a| a.name.value.to_ascii_lowercase())
                    .or_else(|| table_last_ident(name))
                    .unwrap_or_else(|| pt.table.to_ascii_lowercase());
                out_refs.push(ProtectedRef {
                    qualifier,
                    tenant_column: pt.tenant_column.to_ascii_lowercase(),
                    on_scope: None,
                });
            }
            false
        }
        TableFactor::Derived { subquery, .. } => {
            *total_tables = total_tables.saturating_add(1);
            query_has_idor(
                subquery,
                protected,
                active_tenant,
                params,
                outer_scoped,
                depth + 1,
            )
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => collect_table_with_joins(
            table_with_joins,
            protected,
            active_tenant,
            params,
            outer_scoped,
            out_refs,
            inner_join_scope,
            subqueries,
            total_tables,
            depth + 1,
        ),
        _ => false,
    }
}

fn extract_join_on(op: &JoinOperator) -> Option<&Expr> {
    let constraint = match op {
        JoinOperator::Join(c)
        | JoinOperator::Inner(c)
        | JoinOperator::Left(c)
        | JoinOperator::LeftOuter(c)
        | JoinOperator::Right(c)
        | JoinOperator::RightOuter(c)
        | JoinOperator::FullOuter(c)
        | JoinOperator::CrossJoin(c)
        | JoinOperator::Semi(c)
        | JoinOperator::LeftSemi(c)
        | JoinOperator::RightSemi(c)
        | JoinOperator::Anti(c)
        | JoinOperator::LeftAnti(c)
        | JoinOperator::RightAnti(c) => c,
        _ => return None,
    };
    match constraint {
        JoinConstraint::On(expr) => Some(expr),
        _ => None,
    }
}

pub(crate) fn table_last_ident(name: &ObjectName) -> Option<String> {
    name.0
        .last()
        .and_then(|part| part.as_ident())
        .map(|ident| ident.value.to_ascii_lowercase())
}

fn table_schema_ident(name: &ObjectName) -> Option<String> {
    if name.0.len() < 2 {
        return None;
    }
    name.0
        .get(name.0.len().checked_sub(2)?)
        .and_then(|part| part.as_ident())
        .map(|ident| ident.value.to_ascii_lowercase())
}

pub(crate) fn find_protected_table<'a>(
    name: &ObjectName,
    protected: &'a [ProtectedTable],
) -> Option<&'a ProtectedTable> {
    let table_name = table_last_ident(name)?;
    let schema_name = table_schema_ident(name);
    protected.iter().find(|pt| {
        if !pt.table.eq_ignore_ascii_case(&table_name) {
            return false;
        }
        match &pt.schema {
            Some(expected_schema) => schema_name
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(expected_schema)),
            None => true,
        }
    })
}
