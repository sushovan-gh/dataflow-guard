"""Unit tests for SQL AST lineage analysis across DuckDB and PostgreSQL dialects."""

from __future__ import annotations

from pathlib import Path

import pytest

from dataflow_guard.catalog import SchemaCatalog
from dataflow_guard.lattice import Confidentiality, Integrity
from dataflow_guard.sql_lineage import SQLLineageAnalyzer

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture
def catalog() -> SchemaCatalog:
    return SchemaCatalog.from_yaml(EXAMPLES_DIR / "sample_catalog.yaml")


@pytest.fixture
def analyzer(catalog: SchemaCatalog) -> SQLLineageAnalyzer:
    return SQLLineageAnalyzer(catalog=catalog, dialect="duckdb")


def test_select_star_expansion(analyzer: SQLLineageAnalyzer) -> None:
    lin = analyzer.analyze("SELECT * FROM customers")
    col_names = [c.output_name for c in lin.columns]
    assert "ssn" in col_names
    assert "email" in col_names
    assert lin.result_label.confidentiality == Confidentiality.RESTRICTED
    assert "ssn" in lin.result_label.pii_tags
    assert "email" in lin.result_label.pii_tags
    assert not lin.is_pure_aggregate


def test_aliases_and_expressions(analyzer: SQLLineageAnalyzer) -> None:
    lin = analyzer.analyze(
        "SELECT CONCAT(full_name, ' <', email, '>') AS contact, "
        "CASE WHEN annual_income > 100000 THEN 'high' ELSE 'std' END AS bracket "
        "FROM customers"
    )
    assert len(lin.columns) == 2
    contact = lin.columns[0]
    assert contact.output_name == "contact"
    assert contact.label.confidentiality == Confidentiality.CONFIDENTIAL
    assert contact.label.pii_tags == frozenset({"name", "email"})

    bracket = lin.columns[1]
    assert bracket.output_name == "bracket"
    assert bracket.label.confidentiality == Confidentiality.CONFIDENTIAL
    assert bracket.label.pii_tags == frozenset({"financial"})


def test_where_implicit_flow_taint(analyzer: SQLLineageAnalyzer) -> None:
    # Even though only customer_id (INTERNAL) is projected, filtering on ssn (RESTRICTED)
    # introduces an implicit flow that must elevate the output label.
    lin = analyzer.analyze("SELECT customer_id FROM customers WHERE ssn LIKE '123%'")
    assert lin.result_label.confidentiality == Confidentiality.RESTRICTED
    assert "ssn" in lin.result_label.pii_tags
    assert "customers.ssn" in lin.result_label.source_columns
    assert lin.filter_label is not None
    assert not lin.is_pure_aggregate


def test_join_and_untrusted_column_propagation(analyzer: SQLLineageAnalyzer) -> None:
    lin = analyzer.analyze(
        "SELECT c.email, t.body FROM customers c "
        "JOIN support_tickets t ON c.customer_id = t.customer_id"
    )
    assert lin.result_label.confidentiality == Confidentiality.CONFIDENTIAL
    assert lin.result_label.integrity == Integrity.UNTRUSTED
    assert {"email", "user_text"}.issubset(lin.result_label.pii_tags)
    assert lin.referenced_tables == frozenset({"customers", "support_tickets"})


def test_cte_and_derived_subquery_lineage(analyzer: SQLLineageAnalyzer) -> None:
    sql = """
    WITH regional_stats AS (
        SELECT country, COUNT(*) AS customer_cnt, AVG(annual_income) AS avg_inc
        FROM customers
        GROUP BY country
    )
    SELECT country, customer_cnt, avg_inc
    FROM (SELECT * FROM regional_stats) AS sub
    """
    lin = analyzer.analyze(sql)
    assert lin.is_pure_aggregate is True
    assert lin.result_label.aggregation is not None
    assert lin.result_label.aggregation.funcs == frozenset({"COUNT", "AVG"})
    assert lin.result_label.confidentiality == Confidentiality.CONFIDENTIAL
    assert "customers" in lin.referenced_tables


def test_union_set_operation(analyzer: SQLLineageAnalyzer) -> None:
    sql = """
    SELECT email AS contact FROM customers
    UNION ALL
    SELECT email AS contact FROM employees
    """
    lin = analyzer.analyze(sql)
    assert len(lin.columns) == 1
    assert lin.columns[0].label.confidentiality == Confidentiality.CONFIDENTIAL
    assert "email" in lin.columns[0].label.pii_tags
    assert lin.referenced_tables == frozenset({"customers", "employees"})


def test_group_by_pii_and_mixed_aggregate_detection(analyzer: SQLLineageAnalyzer) -> None:
    # Pure aggregate grouped by email -> captures email in group_by_pii_tags
    gb_pii = analyzer.analyze("SELECT email, COUNT(*) AS cnt FROM customers GROUP BY email")
    assert gb_pii.is_pure_aggregate is True
    assert "email" in gb_pii.group_by_pii_tags
    assert gb_pii.result_label.aggregation is not None
    assert "email" in gb_pii.result_label.aggregation.group_by_pii_tags

    # Positional GROUP BY 1
    gb_pos = analyzer.analyze("SELECT country, SUM(annual_income) FROM customers GROUP BY 1")
    assert gb_pos.is_pure_aggregate is True
    assert "customers.country" in gb_pos.group_by_cols
    assert gb_pos.group_by_pii_tags == frozenset()

    # Mixed aggregate + ungrouped raw column -> NOT a pure aggregate
    mixed = analyzer.analyze("SELECT email, COUNT(*) AS cnt FROM customers GROUP BY country")
    assert mixed.is_pure_aggregate is False
    assert mixed.result_label.aggregation is None


def test_postgres_dialect_support(catalog: SchemaCatalog) -> None:
    pg_analyzer = SQLLineageAnalyzer(catalog=catalog, dialect="postgres")
    sql = """
    SELECT department, COUNT(*)::BIGINT AS headcount, AVG(salary) AS avg_sal
    FROM employees
    WHERE email ILIKE '%@example.com'
    GROUP BY department
    """
    lin = pg_analyzer.analyze(sql)
    assert lin.dialect == "postgres"
    assert lin.is_pure_aggregate is True
    assert lin.result_label.confidentiality == Confidentiality.RESTRICTED
    assert {"compensation", "email"}.issubset(lin.result_label.pii_tags)
    assert lin.result_label.aggregation is not None
    assert lin.result_label.aggregation.funcs == frozenset({"COUNT", "AVG"})


def test_write_query_detection(analyzer: SQLLineageAnalyzer) -> None:
    lin = analyzer.analyze("DELETE FROM customers WHERE customer_id = 42")
    assert lin.is_write_query is True
    assert "customers" in lin.referenced_tables
    assert not lin.is_pure_aggregate


def test_window_function_is_not_pure_aggregate(analyzer: SQLLineageAnalyzer) -> None:
    lin = analyzer.analyze(
        "SELECT department, SUM(salary) OVER (PARTITION BY department) AS dept_total "
        "FROM employees"
    )
    assert lin.is_pure_aggregate is False
    assert lin.result_label.aggregation is None
    assert lin.result_label.confidentiality == Confidentiality.RESTRICTED
    assert "compensation" in lin.result_label.pii_tags
