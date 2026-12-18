"""SQL AST information-flow lineage analyzer and DuckDB runtime verifier.

Parses DuckDB and PostgreSQL SQL queries via sqlglot, propagates fine-grained
column/row SecurityLabels through SELECT, expressions, JOINs, CTEs, subqueries,
set operations, WHERE/HAVING implicit flows, and GROUP BY/aggregates, and
enriches pure aggregates with live k-anonymity cardinality metadata in DuckDB.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import duckdb
import sqlglot
from sqlglot import exp

from dataflow_guard.catalog import SchemaCatalog, TablePolicy
from dataflow_guard.differencing import CohortFingerprint
from dataflow_guard.lattice import (
    BOTTOM_LABEL,
    AggregationMeta,
    Confidentiality,
    Integrity,
    SecurityLabel,
    join,
    join_all,
)

_AGG_NAME_MAP: dict[type[exp.Expression], str] = {
    exp.Count: "COUNT",
    exp.Sum: "SUM",
    exp.Avg: "AVG",
    exp.Min: "MIN",
    exp.Max: "MAX",
    exp.Median: "MEDIAN",
    exp.Quantile: "QUANTILE",
    exp.PercentileCont: "QUANTILE",
    exp.PercentileDisc: "QUANTILE",
    exp.Stddev: "STDDEV",
    exp.StddevPop: "STDDEV",
    exp.StddevSamp: "STDDEV",
    exp.Variance: "VARIANCE",
    exp.ArrayAgg: "ARRAY_AGG",
    exp.GroupConcat: "STRING_AGG",
}

_KNOWN_ANONYMOUS_AGGS = frozenset(
    {"COUNT", "SUM", "AVG", "MIN", "MAX", "MEDIAN", "MODE", "STRING_AGG", "ARRAY_AGG", "LIST", "QUANTILE"}
)

_WRITE_EXPR_TYPES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Create,
    exp.Alter,
    exp.Merge,
)


@dataclass(frozen=True)
class ColumnLineage:
    """Lineage and security label for a single output column of a SQL query."""

    output_name: str
    label: SecurityLabel
    is_aggregate: bool = False
    is_group_key: bool = False
    aggregate_funcs: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class QueryLineage:
    """Complete static AST lineage for a SQL query."""

    sql: str
    dialect: str
    columns: tuple[ColumnLineage, ...]
    result_label: SecurityLabel
    referenced_tables: frozenset[str]
    filter_label: SecurityLabel | None = None
    group_by_cols: frozenset[str] = field(default_factory=frozenset)
    group_by_pii_tags: frozenset[str] = field(default_factory=frozenset)
    is_pure_aggregate: bool = False
    has_limit: bool = False
    is_write_query: bool = False


@dataclass(frozen=True)
class GuardedQueryResult:
    """Live DuckDB query execution result paired with its enriched SecurityLabel."""

    sql: str
    column_names: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    lineage: QueryLineage
    label: SecurityLabel
    row_count: int
    cohort: CohortFingerprint | None = None


@dataclass
class _SourceBinding:
    """Resolved table/CTE/subquery binding in a SELECT FROM/JOIN scope."""

    alias: str
    table_name: str | None
    columns: dict[str, SecurityLabel]
    table_policy: TablePolicy | None = None
    referenced_tables: frozenset[str] = field(default_factory=frozenset)


def _extract_agg_func_name(node: exp.Expression) -> str | None:
    for cls, name in _AGG_NAME_MAP.items():
        if isinstance(node, cls):
            return name
    if isinstance(node, exp.AggFunc):
        return node.sql_name().upper()
    if isinstance(node, exp.Anonymous):
        name = node.name.upper()
        if name in _KNOWN_ANONYMOUS_AGGS:
            return name
    return None


def _has_window_func(expr: exp.Expression) -> bool:
    """Return True if expr contains a SQL window function (... OVER (...))."""
    for node in expr.walk():
        if isinstance(node, exp.Subquery):
            continue
        if isinstance(node, exp.Window):
            return True
    return False


def _find_agg_nodes(expr: exp.Expression) -> list[tuple[exp.Expression, str]]:
    """Find true aggregate function nodes, excluding aggregates nested inside window functions."""
    found: list[tuple[exp.Expression, str]] = []

    def _visit(node: exp.Expression) -> None:
        if isinstance(node, (exp.Subquery, exp.Window)):
            return
        agg_name = _extract_agg_func_name(node)
        if agg_name is not None:
            found.append((node, agg_name))
        for child in node.iter_expressions():
            _visit(child)

    _visit(expr)
    return found


def _columns_outside_aggs(expr: exp.Expression) -> list[exp.Column]:
    """Return Column nodes in expr that are NOT inside an aggregate function call."""
    cols: list[exp.Column] = []

    def _visit(node: exp.Expression) -> None:
        if _extract_agg_func_name(node) is not None:
            return
        if isinstance(node, exp.Subquery):
            return
        if isinstance(node, exp.Column):
            cols.append(node)
            return
        for child in node.iter_expressions():
            _visit(child)

    _visit(expr)
    return cols


def _merge_filter_taint(base: SecurityLabel, filter_label: SecurityLabel | None) -> SecurityLabel:
    """Apply implicit flow from WHERE/JOIN ON/HAVING predicates while preserving AggregationMeta."""
    if filter_label is None:
        return base
    return SecurityLabel(
        confidentiality=Confidentiality(max(base.confidentiality, filter_label.confidentiality)),
        integrity=Integrity(min(base.integrity, filter_label.integrity)),
        pii_tags=base.pii_tags | filter_label.pii_tags,
        source_tables=base.source_tables | filter_label.source_tables,
        source_columns=base.source_columns | filter_label.source_columns,
        row_predicates=base.row_predicates | filter_label.row_predicates,
        aggregation=base.aggregation,
    )


class SQLLineageAnalyzer:
    """Static SQL AST information-flow analyzer built on sqlglot."""

    def __init__(self, catalog: SchemaCatalog, dialect: str = "duckdb") -> None:
        self.catalog = catalog
        self.dialect = dialect

    def analyze(self, sql: str, dialect: str | None = None) -> QueryLineage:
        active_dialect = dialect or self.dialect
        ast = sqlglot.parse_one(sql, read=active_dialect)
        return self._analyze_root(ast, sql=sql, dialect=active_dialect, cte_map={})

    def _analyze_root(
        self,
        ast: exp.Expression,
        sql: str,
        dialect: str,
        cte_map: dict[str, _SourceBinding],
    ) -> QueryLineage:
        if isinstance(ast, _WRITE_EXPR_TYPES):
            ref_tables = frozenset(t.name.lower() for t in ast.find_all(exp.Table) if t.name)
            labels = []
            for tname in ref_tables:
                tp = self.catalog.get_table(tname)
                if tp:
                    labels.append(
                        SecurityLabel(
                            confidentiality=tp.default_confidentiality,
                            integrity=tp.default_integrity,
                            source_tables=frozenset({tp.name}),
                        )
                    )
                else:
                    labels.append(self.catalog.unknown_column_label(tname, "*"))
            return QueryLineage(
                sql=sql,
                dialect=dialect,
                columns=(),
                result_label=join_all(labels) if labels else BOTTOM_LABEL,
                referenced_tables=ref_tables,
                is_pure_aggregate=False,
                is_write_query=True,
            )

        local_ctes = dict(cte_map)
        with_clause = ast.args.get("with_")
        if isinstance(with_clause, exp.With):
            for cte in with_clause.expressions:
                if isinstance(cte, exp.CTE) and cte.alias:
                    cte_lineage = self._analyze_root(
                        cte.this,
                        sql=cte.this.sql(dialect=dialect),
                        dialect=dialect,
                        cte_map=local_ctes,
                    )
                    cte_cols = {c.output_name.lower(): c.label for c in cte_lineage.columns}
                    local_ctes[cte.alias.lower()] = _SourceBinding(
                        alias=cte.alias.lower(),
                        table_name=None,
                        columns=cte_cols,
                        table_policy=None,
                        referenced_tables=cte_lineage.referenced_tables,
                    )

        if isinstance(ast, exp.SetOperation):
            return self._analyze_set_operation(ast, sql=sql, dialect=dialect, cte_map=local_ctes)
        if isinstance(ast, exp.Subquery):
            return self._analyze_root(ast.this, sql=sql, dialect=dialect, cte_map=local_ctes)
        if isinstance(ast, exp.Select):
            return self._analyze_select(ast, sql=sql, dialect=dialect, cte_map=local_ctes)

        raise ValueError(f"Unsupported SQL statement type: {type(ast).__name__}")

    def _analyze_set_operation(
        self,
        node: exp.SetOperation,
        sql: str,
        dialect: str,
        cte_map: dict[str, _SourceBinding],
    ) -> QueryLineage:
        left = self._analyze_root(node.this, sql=node.this.sql(dialect=dialect), dialect=dialect, cte_map=cte_map)
        right = self._analyze_root(
            node.expression, sql=node.expression.sql(dialect=dialect), dialect=dialect, cte_map=cte_map
        )

        merged_cols: list[ColumnLineage] = []
        max_len = max(len(left.columns), len(right.columns))
        for idx in range(max_len):
            l_col = left.columns[idx] if idx < len(left.columns) else None
            r_col = right.columns[idx] if idx < len(right.columns) else None
            if l_col and r_col:
                merged_label = join(l_col.label, r_col.label)
                merged_cols.append(
                    ColumnLineage(
                        output_name=l_col.output_name,
                        label=merged_label,
                        is_aggregate=l_col.is_aggregate and r_col.is_aggregate,
                        is_group_key=l_col.is_group_key and r_col.is_group_key,
                        aggregate_funcs=l_col.aggregate_funcs | r_col.aggregate_funcs,
                    )
                )
            elif l_col:
                merged_cols.append(l_col)
            elif r_col:
                merged_cols.append(r_col)

        result_label = join(left.result_label, right.result_label)
        is_pure = left.is_pure_aggregate and right.is_pure_aggregate
        return QueryLineage(
            sql=sql,
            dialect=dialect,
            columns=tuple(merged_cols),
            result_label=result_label,
            referenced_tables=left.referenced_tables | right.referenced_tables,
            filter_label=(
                join(left.filter_label, right.filter_label)
                if left.filter_label and right.filter_label
                else (left.filter_label or right.filter_label)
            ),
            group_by_cols=left.group_by_cols | right.group_by_cols,
            group_by_pii_tags=left.group_by_pii_tags | right.group_by_pii_tags,
            is_pure_aggregate=is_pure,
            has_limit=node.args.get("limit") is not None,
            is_write_query=False,
        )

    def _resolve_source(
        self,
        source_expr: exp.Expression,
        dialect: str,
        cte_map: dict[str, _SourceBinding],
    ) -> _SourceBinding:
        if isinstance(source_expr, exp.Table):
            tname = source_expr.name.lower()
            alias = (source_expr.alias or source_expr.name).lower()
            if tname in cte_map:
                cte = cte_map[tname]
                return _SourceBinding(
                    alias=alias,
                    table_name=None,
                    columns=dict(cte.columns),
                    table_policy=None,
                    referenced_tables=cte.referenced_tables,
                )
            tp = self.catalog.get_table(tname)
            if tp is not None:
                cols = {col_name: tp.column_label(col_name) for col_name in tp.column_names()}
                return _SourceBinding(
                    alias=alias,
                    table_name=tp.name,
                    columns=cols,
                    table_policy=tp,
                    referenced_tables=frozenset({tp.name}),
                )
            return _SourceBinding(
                alias=alias,
                table_name=tname,
                columns={},
                table_policy=None,
                referenced_tables=frozenset({tname}) if tname else frozenset(),
            )

        if isinstance(source_expr, exp.Subquery):
            alias = (source_expr.alias or "__subquery__").lower()
            sub_lineage = self._analyze_root(
                source_expr.this,
                sql=source_expr.this.sql(dialect=dialect),
                dialect=dialect,
                cte_map=cte_map,
            )
            cols = {c.output_name.lower(): c.label for c in sub_lineage.columns}
            return _SourceBinding(
                alias=alias,
                table_name=None,
                columns=cols,
                table_policy=None,
                referenced_tables=sub_lineage.referenced_tables,
            )

        return _SourceBinding(alias="__unknown__", table_name=None, columns={})

    def _resolve_column(
        self,
        col: exp.Column,
        sources: dict[str, _SourceBinding],
        source_list: list[_SourceBinding],
    ) -> SecurityLabel:
        col_name = col.name.lower()
        table_qual = col.table.lower() if col.table else ""

        if table_qual:
            binding = sources.get(table_qual)
            if binding is not None:
                if col_name in binding.columns:
                    return binding.columns[col_name]
                if binding.table_policy is not None:
                    return binding.table_policy.column_label(col_name)
                return self.catalog.unknown_column_label(binding.table_name or table_qual, col_name)
            tp = self.catalog.get_table(table_qual)
            if tp is not None:
                return tp.column_label(col_name)
            return self.catalog.unknown_column_label(table_qual, col_name)

        # Unqualified column: search sources in FROM/JOIN order
        matches: list[SecurityLabel] = []
        for binding in source_list:
            if col_name in binding.columns:
                matches.append(binding.columns[col_name])
        if matches:
            return join_all(matches)

        # Fall back to first table policy or unknown default
        if len(source_list) == 1:
            b = source_list[0]
            if b.table_policy is not None:
                return b.table_policy.column_label(col_name)
            return self.catalog.unknown_column_label(b.table_name or b.alias, col_name)

        return self.catalog.unknown_column_label("", col_name)

    def _table_scope_label(self, source_list: list[_SourceBinding]) -> SecurityLabel:
        """Default label for row-existence aggregates such as COUNT(*)."""
        labels: list[SecurityLabel] = []
        for binding in source_list:
            if binding.table_policy is not None:
                labels.append(
                    SecurityLabel(
                        confidentiality=binding.table_policy.default_confidentiality,
                        integrity=binding.table_policy.default_integrity,
                        source_tables=frozenset({binding.table_policy.name}),
                    )
                )
            elif binding.columns:
                labels.append(join_all(binding.columns.values()))
            elif binding.table_name:
                labels.append(self.catalog.unknown_column_label(binding.table_name, "*"))
        return join_all(labels) if labels else BOTTOM_LABEL

    def _eval_expr_columns(
        self,
        expr: exp.Expression,
        sources: dict[str, _SourceBinding],
        source_list: list[_SourceBinding],
        dialect: str,
        cte_map: dict[str, _SourceBinding],
    ) -> list[SecurityLabel]:
        labels: list[SecurityLabel] = []
        for node in expr.walk():
            if isinstance(node, exp.Subquery):
                sub = self._analyze_root(node.this, sql=node.this.sql(dialect=dialect), dialect=dialect, cte_map=cte_map)
                labels.append(sub.result_label)
            elif isinstance(node, exp.Column):
                labels.append(self._resolve_column(node, sources, source_list))
        return labels

    def _analyze_select(
        self,
        select: exp.Select,
        sql: str,
        dialect: str,
        cte_map: dict[str, _SourceBinding],
    ) -> QueryLineage:
        sources: dict[str, _SourceBinding] = {}
        source_list: list[_SourceBinding] = []
        referenced_tables: set[str] = set()

        from_clause = select.args.get("from_")
        if isinstance(from_clause, exp.From) and from_clause.this is not None:
            b = self._resolve_source(from_clause.this, dialect=dialect, cte_map=cte_map)
            sources[b.alias] = b
            source_list.append(b)
            referenced_tables.update(b.referenced_tables)

        join_predicates: list[exp.Expression] = []
        for j in select.args.get("joins") or []:
            if isinstance(j, exp.Join):
                b = self._resolve_source(j.this, dialect=dialect, cte_map=cte_map)
                sources[b.alias] = b
                source_list.append(b)
                referenced_tables.update(b.referenced_tables)
                on_expr = j.args.get("on")
                if isinstance(on_expr, exp.Expression):
                    join_predicates.append(on_expr)

        # Implicit flow from WHERE, JOIN ON, HAVING, QUALIFY
        predicate_labels: list[SecurityLabel] = []
        predicate_texts: list[str] = []

        where_clause = select.args.get("where")
        if isinstance(where_clause, exp.Where) and where_clause.this is not None:
            predicate_texts.append(where_clause.this.sql(dialect=dialect))
            predicate_labels.extend(
                self._eval_expr_columns(where_clause.this, sources, source_list, dialect, cte_map)
            )

        for on_expr in join_predicates:
            predicate_texts.append(on_expr.sql(dialect=dialect))
            predicate_labels.extend(
                self._eval_expr_columns(on_expr, sources, source_list, dialect, cte_map)
            )

        having_clause = select.args.get("having")
        if isinstance(having_clause, exp.Having) and having_clause.this is not None:
            predicate_texts.append(having_clause.this.sql(dialect=dialect))
            predicate_labels.extend(
                self._eval_expr_columns(having_clause.this, sources, source_list, dialect, cte_map)
            )

        qualify_clause = select.args.get("qualify")
        if isinstance(qualify_clause, exp.Qualify) and qualify_clause.this is not None:
            predicate_texts.append(qualify_clause.this.sql(dialect=dialect))
            predicate_labels.extend(
                self._eval_expr_columns(qualify_clause.this, sources, source_list, dialect, cte_map)
            )

        filter_label: SecurityLabel | None = None
        if predicate_labels:
            joined_pred = join_all(predicate_labels)
            filter_label = SecurityLabel(
                confidentiality=joined_pred.confidentiality,
                integrity=joined_pred.integrity,
                pii_tags=joined_pred.pii_tags,
                source_tables=joined_pred.source_tables,
                source_columns=joined_pred.source_columns,
                row_predicates=joined_pred.row_predicates | frozenset(predicate_texts),
                aggregation=None,
            )

        # Resolve GROUP BY columns and PII tags
        group_clause = select.args.get("group")
        group_by_expr_sqls: set[str] = set()
        group_by_col_names: set[str] = set()
        group_by_pii_tags: set[str] = set()
        select_exprs = list(select.expressions)

        if isinstance(group_clause, exp.Group):
            for g_expr in group_clause.expressions:
                target_expr = g_expr
                if isinstance(g_expr, exp.Literal) and g_expr.is_int:
                    pos = int(g_expr.this) - 1
                    if 0 <= pos < len(select_exprs):
                        proj = select_exprs[pos]
                        target_expr = proj.this if isinstance(proj, exp.Alias) else proj
                group_by_expr_sqls.add(target_expr.sql(dialect=dialect).lower())
                for col in target_expr.find_all(exp.Column):
                    col_lbl = self._resolve_column(col, sources, source_list)
                    group_by_col_names.update(col_lbl.source_columns or {col.name.lower()})
                    group_by_pii_tags.update(col_lbl.pii_tags)

        # Analyze SELECT projections
        column_lineages: list[ColumnLineage] = []
        query_has_any_agg = False
        all_agg_funcs: set[str] = set()

        for idx, proj in enumerate(select_exprs):
            if isinstance(proj, exp.Star):
                for binding in source_list:
                    if binding.columns:
                        for cname, clbl in binding.columns.items():
                            eff = _merge_filter_taint(clbl, filter_label)
                            is_already_agg = bool(eff.aggregation and eff.aggregation.is_pure_aggregate)
                            column_lineages.append(
                                ColumnLineage(
                                    output_name=cname,
                                    label=eff,
                                    is_aggregate=is_already_agg,
                                    is_group_key=False,
                                    aggregate_funcs=eff.aggregation.funcs if eff.aggregation else frozenset(),
                                )
                            )
                    else:
                        eff = _merge_filter_taint(
                            self.catalog.unknown_column_label(binding.table_name or binding.alias, "*"),
                            filter_label,
                        )
                        column_lineages.append(ColumnLineage(output_name="*", label=eff))
                continue

            if isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star):
                qual = proj.table.lower()
                binding = sources.get(qual)
                if binding and binding.columns:
                    for cname, clbl in binding.columns.items():
                        eff = _merge_filter_taint(clbl, filter_label)
                        is_already_agg = bool(eff.aggregation and eff.aggregation.is_pure_aggregate)
                        column_lineages.append(
                            ColumnLineage(
                                output_name=cname,
                                label=eff,
                                is_aggregate=is_already_agg,
                                is_group_key=False,
                                aggregate_funcs=eff.aggregation.funcs if eff.aggregation else frozenset(),
                            )
                        )
                else:
                    eff = _merge_filter_taint(self.catalog.unknown_column_label(qual, "*"), filter_label)
                    column_lineages.append(ColumnLineage(output_name=f"{qual}.*", label=eff))
                continue

            if isinstance(proj, exp.Alias):
                out_name = proj.alias
                inner_expr = proj.this
            else:
                out_name = proj.alias_or_name or f"col_{idx}"
                inner_expr = proj

            has_window = _has_window_func(inner_expr)
            agg_nodes = [] if has_window else _find_agg_nodes(inner_expr)
            proj_agg_funcs = frozenset(name for _, name in agg_nodes)
            is_agg_proj = bool(proj_agg_funcs) and not has_window
            if is_agg_proj:
                query_has_any_agg = True
                all_agg_funcs.update(proj_agg_funcs)

            expr_labels = self._eval_expr_columns(inner_expr, sources, source_list, dialect, cte_map)
            if is_agg_proj and not expr_labels:
                # e.g., COUNT(*) or COUNT(1)
                expr_labels = [self._table_scope_label(source_list)]

            base_label = join_all(expr_labels) if expr_labels else BOTTOM_LABEL
            eff_label = _merge_filter_taint(base_label, filter_label)

            # Check if projection is a group-by key
            outer_cols = _columns_outside_aggs(inner_expr)
            outer_col_ids: set[str] = set()
            for oc in outer_cols:
                oc_lbl = self._resolve_column(oc, sources, source_list)
                outer_col_ids.update(oc_lbl.source_columns or {oc.name.lower()})

            is_group_key = False
            if not is_agg_proj and not has_window and group_by_expr_sqls:
                inner_sql_l = inner_expr.sql(dialect=dialect).lower()
                if inner_sql_l in group_by_expr_sqls or (outer_col_ids and outer_col_ids.issubset(group_by_col_names)):
                    is_group_key = True

            # Determine if a non-aggregate projection is already a pure aggregate coming from a CTE/subquery
            inherited_pure_agg = bool(
                not is_agg_proj
                and not has_window
                and base_label.aggregation
                and base_label.aggregation.is_pure_aggregate
            )
            if inherited_pure_agg and base_label.aggregation is not None:
                all_agg_funcs.update(base_label.aggregation.funcs)

            column_lineages.append(
                ColumnLineage(
                    output_name=out_name,
                    label=eff_label,
                    is_aggregate=is_agg_proj or inherited_pure_agg,
                    is_group_key=is_group_key,
                    aggregate_funcs=(
                        proj_agg_funcs
                        if is_agg_proj
                        else (base_label.aggregation.funcs if inherited_pure_agg and base_label.aggregation else frozenset())
                    ),
                )
            )

        # Determine if the entire query is a pure aggregate:
        # Either the query has aggregate functions (with all other columns being group keys or literals),
        # OR all projections inherit pure-aggregate labels from CTEs/subqueries.
        has_raw_row_projection = False
        has_inherited_agg = False
        for col_lin in column_lineages:
            if col_lin.is_aggregate:
                if not query_has_any_agg:
                    has_inherited_agg = True
                continue
            if col_lin.is_group_key:
                continue
            if not col_lin.label.source_tables and not col_lin.label.source_columns:
                # Constant literal projection
                continue
            has_raw_row_projection = True

        is_pure_aggregate = (query_has_any_agg or has_inherited_agg) and not has_raw_row_projection

        # Attach AggregationMeta to output columns and overall result_label when pure aggregate
        final_columns: list[ColumnLineage] = []
        if is_pure_aggregate and query_has_any_agg:
            gb_cols_fs = frozenset(group_by_col_names)
            gb_pii_fs = frozenset(group_by_pii_tags)
            funcs_fs = frozenset(all_agg_funcs)
            agg_meta = AggregationMeta(
                funcs=funcs_fs,
                group_by_cols=gb_cols_fs,
                group_by_pii_tags=gb_pii_fs,
                min_group_size=None,
                distinct_entity_count=None,
                is_pure_aggregate=True,
            )
            for col_lin in column_lineages:
                col_agg = AggregationMeta(
                    funcs=col_lin.aggregate_funcs or funcs_fs,
                    group_by_cols=gb_cols_fs,
                    group_by_pii_tags=gb_pii_fs,
                    min_group_size=None,
                    distinct_entity_count=None,
                    is_pure_aggregate=True,
                )
                final_columns.append(
                    ColumnLineage(
                        output_name=col_lin.output_name,
                        label=col_lin.label.with_aggregation(col_agg),
                        is_aggregate=col_lin.is_aggregate,
                        is_group_key=col_lin.is_group_key,
                        aggregate_funcs=col_lin.aggregate_funcs,
                    )
                )
            raw_joined = join_all([c.label for c in final_columns]) if final_columns else self._table_scope_label(source_list)
            raw_joined = _merge_filter_taint(raw_joined, filter_label)
            result_label = raw_joined.with_aggregation(agg_meta)
        else:
            final_columns = column_lineages
            raw_joined = join_all([c.label for c in final_columns]) if final_columns else self._table_scope_label(source_list)
            result_label = _merge_filter_taint(raw_joined, filter_label)
            if not is_pure_aggregate:
                result_label = result_label.with_aggregation(None)

        return QueryLineage(
            sql=sql,
            dialect=dialect,
            columns=tuple(final_columns),
            result_label=result_label,
            referenced_tables=frozenset(referenced_tables),
            filter_label=filter_label,
            group_by_cols=frozenset(group_by_col_names),
            group_by_pii_tags=frozenset(group_by_pii_tags),
            is_pure_aggregate=is_pure_aggregate,
            has_limit=select.args.get("limit") is not None,
            is_write_query=False,
        )


class DuckDBGuardedExecutor:
    """Executes SQL against DuckDB and enriches labels with runtime cardinality & row policies."""

    def __init__(self, conn: duckdb.DuckDBPyConnection, catalog: SchemaCatalog) -> None:
        self.conn = conn
        self.catalog = catalog
        self.analyzer = SQLLineageAnalyzer(catalog=catalog, dialect="duckdb")

    def execute(self, sql: str) -> GuardedQueryResult:
        lineage = self.analyzer.analyze(sql, dialect="duckdb")
        cursor = self.conn.execute(sql)
        rows_raw = cursor.fetchall()
        col_names = tuple(desc[0] for desc in (cursor.description or []))
        rows = tuple(tuple(r) for r in rows_raw)

        label = lineage.result_label

        # 1. Runtime row-policy elevation
        label = self._apply_runtime_row_policies(sql, lineage, label)

        # 2. Runtime quantitative k-anonymity cardinality & cohort verification for pure aggregates
        cohort: CohortFingerprint | None = None
        if lineage.is_pure_aggregate and label.aggregation is not None:
            min_grp, distinct_ent, cohort = self._compute_runtime_cardinality(sql, lineage)
            enriched_agg = AggregationMeta(
                func=label.aggregation.func,
                funcs=label.aggregation.funcs,
                group_by_cols=label.aggregation.group_by_cols,
                group_by_pii_tags=label.aggregation.group_by_pii_tags,
                min_group_size=min_grp,
                distinct_entity_count=distinct_ent,
                is_pure_aggregate=True,
            )
            label = label.with_aggregation(enriched_agg)

        return GuardedQueryResult(
            sql=sql,
            column_names=col_names,
            rows=rows,
            lineage=lineage,
            label=label,
            row_count=len(rows),
            cohort=cohort,
        )

    def _apply_runtime_row_policies(
        self,
        sql: str,
        lineage: QueryLineage,
        label: SecurityLabel,
    ) -> SecurityLabel:
        ast = sqlglot.parse_one(sql, read="duckdb")
        single_table_where: str | None = None
        if isinstance(ast, exp.Select) and not ast.args.get("joins") and len(lineage.referenced_tables) == 1:
            where_node = ast.args.get("where")
            if isinstance(where_node, exp.Where) and where_node.this is not None:
                single_table_where = where_node.this.sql(dialect="duckdb")

        conf = label.confidentiality
        integ = label.integrity
        pii_tags = set(label.pii_tags)
        row_preds = set(label.row_predicates)

        for tname in lineage.referenced_tables:
            tp = self.catalog.get_table(tname)
            if tp is None or not tp.row_policies:
                continue
            for rp in tp.row_policies:
                if single_table_where:
                    check_sql = f"SELECT COUNT(*) FROM {tname} WHERE ({single_table_where}) AND ({rp.predicate})"
                else:
                    check_sql = f"SELECT COUNT(*) FROM {tname} WHERE ({rp.predicate})"
                try:
                    cnt = self.conn.execute(check_sql).fetchone()
                    matched = bool(cnt and cnt[0] > 0)
                except duckdb.Error:
                    # Conservative: if predicate cannot be checked cleanly, assume policy could apply
                    matched = True

                if matched:
                    if rp.confidentiality is not None:
                        conf = Confidentiality(max(conf, rp.confidentiality))
                    if rp.integrity is not None:
                        integ = Integrity(min(integ, rp.integrity))
                    pii_tags.update(rp.add_pii_tags)
                    row_preds.add(f"{tname}:{rp.name}({rp.predicate})")

        return SecurityLabel(
            confidentiality=conf,
            integrity=integ,
            pii_tags=frozenset(pii_tags),
            source_tables=label.source_tables,
            source_columns=label.source_columns,
            row_predicates=frozenset(row_preds),
            aggregation=label.aggregation,
        )

    def _find_entity_key_expr(self, select: exp.Select) -> str | None:
        """Locate an entity_key column resolvable in the SELECT FROM/JOIN scope."""
        candidates: list[str] = []
        from_clause = select.args.get("from_")
        if isinstance(from_clause, exp.From) and isinstance(from_clause.this, exp.Table):
            t = from_clause.this
            tp = self.catalog.get_table(t.name)
            if tp:
                alias = t.alias or t.name
                for ek in tp.entity_key_columns():
                    candidates.append(f"{alias}.{ek}")

        for j in select.args.get("joins") or []:
            if isinstance(j, exp.Join) and isinstance(j.this, exp.Table):
                t = j.this
                tp = self.catalog.get_table(t.name)
                if tp:
                    alias = t.alias or t.name
                    for ek in tp.entity_key_columns():
                        candidates.append(f"{alias}.{ek}")

        return candidates[0] if candidates else None

    def _compute_runtime_cardinality(
        self,
        sql: str,
        lineage: QueryLineage,
    ) -> tuple[int | None, int | None, CohortFingerprint | None]:
        """Run companion DuckDB queries for min_group_size, distinct_entity_count, and cohort."""
        ast = sqlglot.parse_one(sql, read="duckdb")
        if not isinstance(ast, exp.Select):
            return (None, None, None)

        # If outer SELECT has no direct agg/group but reads from a CTE that performed the aggregation,
        # inspect the last CTE select for cardinality.
        target_select = ast
        with_clause = ast.args.get("with_")
        has_direct_agg = bool(_find_agg_nodes(exp.Tuple(expressions=list(ast.expressions)))) or bool(
            ast.args.get("group")
        )
        if not has_direct_agg and isinstance(with_clause, exp.With) and with_clause.expressions:
            last_cte = with_clause.expressions[-1]
            if isinstance(last_cte, exp.CTE) and isinstance(last_cte.this, exp.Select):
                target_select = last_cte.this.copy()
                # Preserve earlier CTEs if any
                prior_ctes = list(with_clause.expressions[:-1])
                if prior_ctes:
                    target_select.set("with_", exp.With(expressions=[c.copy() for c in prior_ctes]))
        else:
            target_select = ast.copy()

        entity_key_expr = self._find_entity_key_expr(target_select)

        # Build companion inner query: same WITH/FROM/JOIN/WHERE/GROUP BY/HAVING, projecting COUNT(*)
        verify_inner = target_select.copy()
        verify_inner.set("order", None)
        verify_inner.set("limit", None)
        verify_inner.set("offset", None)

        # Rewrite positional GROUP BY (e.g. GROUP BY 1) to explicit expressions before replacing projections
        orig_select_exprs = list(target_select.expressions)
        group_clause = verify_inner.args.get("group")
        if isinstance(group_clause, exp.Group):
            rewritten_groups: list[exp.Expression] = []
            for g_expr in group_clause.expressions:
                if isinstance(g_expr, exp.Literal) and g_expr.is_int:
                    pos = int(g_expr.this) - 1
                    if 0 <= pos < len(orig_select_exprs):
                        proj = orig_select_exprs[pos]
                        rewritten_groups.append((proj.this if isinstance(proj, exp.Alias) else proj).copy())
                        continue
                rewritten_groups.append(g_expr.copy())
            verify_inner.set("group", exp.Group(expressions=rewritten_groups))

        proj_sqls = ["COUNT(*) AS _dfg_cnt"]
        if entity_key_expr:
            proj_sqls.append(f"COUNT(DISTINCT {entity_key_expr}) AS _dfg_ent_cnt")

        verify_inner.set("expressions", [sqlglot.parse_one(p, read="duckdb") for p in proj_sqls])

        if entity_key_expr:
            wrapper_sql = (
                f"SELECT MIN(_dfg_cnt), MIN(_dfg_ent_cnt) FROM ({verify_inner.sql(dialect='duckdb')}) AS _dfg_v"
            )
        else:
            wrapper_sql = f"SELECT MIN(_dfg_cnt), NULL FROM ({verify_inner.sql(dialect='duckdb')}) AS _dfg_v"

        try:
            row = self.conn.execute(wrapper_sql).fetchone()
        except duckdb.Error:
            return (None, None, None)

        if row is None or row[0] is None:
            return (0, 0 if entity_key_expr else None, None)

        min_grp = int(row[0])
        min_ent = int(row[1]) if row[1] is not None else None

        cohort: CohortFingerprint | None = None
        if entity_key_expr:
            cohort_q = target_select.copy()
            cohort_q.set("group", None)
            cohort_q.set("having", None)
            cohort_q.set("order", None)
            cohort_q.set("limit", None)
            cohort_q.set("offset", None)
            cohort_q.set("distinct", exp.Distinct())
            cohort_q.set(
                "expressions",
                [sqlglot.parse_one(f"CAST({entity_key_expr} AS VARCHAR)", read="duckdb")],
            )
            try:
                ent_rows = self.conn.execute(cohort_q.sql(dialect="duckdb")).fetchall()
                cohort = CohortFingerprint.from_raw_ids(
                    table_scope=lineage.referenced_tables,
                    raw_ids=(r[0] for r in ent_rows if r[0] is not None),
                    query_id=sql[:80],
                )
            except duckdb.Error:
                cohort = None

        return (min_grp, min_ent, cohort)
