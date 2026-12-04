//! Tenant IDOR AST analysis for DML statements (`UPDATE`, `DELETE`, `INSERT`).
//!
//! No I/O, no threads, no panics, WASM-safe.

use crate::detectors::tenant_idor::analyzer::{
    collect_table_with_joins, find_protected_table, is_protected_ref_scoped, query_has_idor,
    table_last_ident,
};
use crate::detectors::tenant_idor::predicates::{
    collect_subqueries_in_expr, expr_matches_active_tenant, extract_col_ref,
    extract_guaranteed_scope, ColRef, ParamBindings, PredicateScope, MAX_AST_DEPTH,
};
use crate::detectors::tenant_idor::ProtectedTable;
use sqlparser::ast::{
    Assignment, AssignmentTarget, Delete, FromTable, Insert, OnConflictAction, OnInsert,
    SelectItem, SetExpr, TableObject, Update, UpdateTableFromKind,
};
use std::collections::BTreeSet;

pub(crate) fn update_has_idor(
    update: &Update,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    let mut protected_refs = Vec::new();
    let mut inner_join_scope = PredicateScope::default();
    let mut subqueries = Vec::new();
    let mut total_tables = 0_usize;

    if collect_table_with_joins(
        &update.table,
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

    if let Some(from) = &update.from {
        let from_tables = match from {
            UpdateTableFromKind::BeforeSet(t) | UpdateTableFromKind::AfterSet(t) => t,
        };
        for twj in from_tables {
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
    }

    let where_scope = update
        .selection
        .as_ref()
        .map(|expr| {
            collect_subqueries_in_expr(expr, &mut subqueries, 0);
            extract_guaranteed_scope(expr, active_tenant, params, outer_scoped, 0)
        })
        .unwrap_or_default();

    let mut combined = where_scope;
    combined.merge_and(inner_join_scope);
    combined.close_equijoins();

    let allow_unqualified = total_tables <= 1 || protected_refs.len() == 1;
    for pref in &protected_refs {
        if !is_protected_ref_scoped(pref, &combined, allow_unqualified) {
            return true;
        }
        if assignments_reassign_tenant(
            &update.assignments,
            &pref.tenant_column,
            active_tenant,
            params,
            outer_scoped,
        ) {
            return true;
        }
    }

    for assign in &update.assignments {
        collect_subqueries_in_expr(&assign.value, &mut subqueries, 0);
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

pub(crate) fn delete_has_idor(
    delete: &Delete,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    let mut protected_refs = Vec::new();
    let mut inner_join_scope = PredicateScope::default();
    let mut subqueries = Vec::new();
    let mut total_tables = 0_usize;

    let from_tables = match &delete.from {
        FromTable::WithFromKeyword(t) | FromTable::WithoutKeyword(t) => t,
    };
    for twj in from_tables {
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
    if let Some(using_tables) = &delete.using {
        for twj in using_tables {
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
    }

    let where_scope = delete
        .selection
        .as_ref()
        .map(|expr| {
            collect_subqueries_in_expr(expr, &mut subqueries, 0);
            extract_guaranteed_scope(expr, active_tenant, params, outer_scoped, 0)
        })
        .unwrap_or_default();

    let mut combined = where_scope;
    combined.merge_and(inner_join_scope);
    combined.close_equijoins();

    let allow_unqualified = total_tables <= 1 || protected_refs.len() == 1;
    for pref in &protected_refs {
        if !is_protected_ref_scoped(pref, &combined, allow_unqualified) {
            return true;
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

pub(crate) fn insert_has_idor(
    insert: &Insert,
    protected: &[ProtectedTable],
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    if let Some(source) = &insert.source {
        if query_has_idor(
            source,
            protected,
            active_tenant,
            params,
            outer_scoped,
            depth + 1,
        ) {
            return true;
        }
    }

    let target_name = match &insert.table {
        TableObject::TableName(name) => name,
        TableObject::TableFunction(_) | TableObject::TableQuery(_) => return false,
    };
    let Some(pt) = find_protected_table(target_name, protected) else {
        return false;
    };
    let tenant_col = pt.tenant_column.to_ascii_lowercase();

    if let Some(on_insert) = &insert.on {
        let on_assigns = match on_insert {
            OnInsert::DuplicateKeyUpdate(a) => Some(a.as_slice()),
            OnInsert::OnConflict(oc) => match &oc.action {
                OnConflictAction::DoUpdate(du) => Some(du.assignments.as_slice()),
                OnConflictAction::DoNothing => None,
            },
            _ => None,
        };
        if let Some(assigns) = on_assigns {
            if assignments_reassign_tenant(
                assigns,
                &tenant_col,
                active_tenant,
                params,
                outer_scoped,
            ) {
                return true;
            }
        }
    }

    if !insert.assignments.is_empty() {
        let has_matching = insert.assignments.iter().any(|a| {
            assignment_targets_column(&a.target, &tenant_col)
                && expr_matches_active_tenant(&a.value, active_tenant, params, outer_scoped)
        });
        return !has_matching;
    }

    let col_idx = insert
        .columns
        .iter()
        .position(|c| table_last_ident(c).is_some_and(|n| n == tenant_col));
    let Some(tenant_idx) = col_idx else {
        return true;
    };

    let Some(source) = &insert.source else {
        return true;
    };

    insert_source_violates_tenant(
        source.body.as_ref(),
        tenant_idx,
        active_tenant,
        params,
        outer_scoped,
        depth + 1,
    )
}

fn insert_source_violates_tenant(
    body: &SetExpr,
    tenant_idx: usize,
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
    depth: usize,
) -> bool {
    if depth >= MAX_AST_DEPTH {
        return true;
    }
    match body {
        SetExpr::Values(values) => {
            if values.rows.is_empty() {
                return true;
            }
            for row in &values.rows {
                let Some(expr) = row.content.get(tenant_idx) else {
                    return true;
                };
                if !expr_matches_active_tenant(expr, active_tenant, params, outer_scoped) {
                    return true;
                }
            }
            false
        }
        SetExpr::Select(select) => {
            let Some(item) = select.projection.get(tenant_idx) else {
                return true;
            };
            let expr = match item {
                SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => e,
                _ => return true,
            };
            if expr_matches_active_tenant(expr, active_tenant, params, outer_scoped) {
                return false;
            }
            if let Some(proj_col) = extract_col_ref(expr) {
                let where_scope = select
                    .selection
                    .as_ref()
                    .map(|e| extract_guaranteed_scope(e, active_tenant, params, outer_scoped, 0))
                    .unwrap_or_default();
                if where_scope.scoped_cols.contains(&proj_col) {
                    return false;
                }
            }
            true
        }
        SetExpr::Query(q) => insert_source_violates_tenant(
            q.body.as_ref(),
            tenant_idx,
            active_tenant,
            params,
            outer_scoped,
            depth + 1,
        ),
        SetExpr::SetOperation { left, right, .. } => {
            insert_source_violates_tenant(
                left,
                tenant_idx,
                active_tenant,
                params,
                outer_scoped,
                depth + 1,
            ) || insert_source_violates_tenant(
                right,
                tenant_idx,
                active_tenant,
                params,
                outer_scoped,
                depth + 1,
            )
        }
        _ => true,
    }
}

fn assignments_reassign_tenant(
    assignments: &[Assignment],
    tenant_col: &str,
    active_tenant: &str,
    params: ParamBindings<'_>,
    outer_scoped: &BTreeSet<ColRef>,
) -> bool {
    assignments.iter().any(|assign| {
        assignment_targets_column(&assign.target, tenant_col)
            && !expr_matches_active_tenant(&assign.value, active_tenant, params, outer_scoped)
    })
}

fn assignment_targets_column(target: &AssignmentTarget, tenant_col: &str) -> bool {
    match target {
        AssignmentTarget::ColumnName(name) => {
            table_last_ident(name).is_some_and(|col| col == tenant_col)
        }
        AssignmentTarget::Tuple(names) => names
            .iter()
            .any(|name| table_last_ident(name).is_some_and(|col| col == tenant_col)),
    }
}
