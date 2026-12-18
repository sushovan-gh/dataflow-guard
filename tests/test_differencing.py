"""Unit and DuckDB end-to-end tests for the multi-query differencing guard."""

from __future__ import annotations

from pathlib import Path

import duckdb

from dataflow_guard import (
    AgentContext,
    CohortFingerprint,
    DecisionType,
    DeclassificationPolicy,
    DifferencingGuard,
    DuckDBGuardedExecutor,
    MCPFirewall,
    SchemaCatalog,
)

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_differencing_guard_blocks_small_set_difference() -> None:
    guard = DifferencingGuard()
    s1 = CohortFingerprint.from_raw_ids({"employees"}, range(1, 21), query_id="q1")
    assert guard.check(s1, min_k=5).allowed is True
    guard.record_release(s1)

    # S2 removes 1 employee -> |S1 \ S2| = 1 < 5 -> BLOCK
    s2 = CohortFingerprint.from_raw_ids({"employees"}, range(2, 21), query_id="q2")
    res = guard.check(s2, min_k=5)
    assert res.allowed is False
    assert res.diff_right == 1
    assert res.symmetric_diff == 1
    assert "differencing violation" in res.reason.lower()

    # Exact same cohort repeated -> allowed (0 new information)
    assert guard.check(s1, min_k=5).allowed is True

    # Disjoint cohort -> allowed
    s3 = CohortFingerprint.from_raw_ids({"employees"}, range(100, 120), query_id="q3")
    assert guard.check(s3, min_k=5).allowed is True

    # Overlapping cohort whose difference is >= k on both sides -> allowed
    s4 = CohortFingerprint.from_raw_ids({"employees"}, range(1, 15), query_id="q4")
    assert guard.check(s4, min_k=5).allowed is True


def test_e2e_duckdb_two_query_differencing_attack_blocked() -> None:
    catalog = SchemaCatalog.from_yaml(EXAMPLES_DIR / "sample_catalog.yaml")
    policy = DeclassificationPolicy.from_yaml(EXAMPLES_DIR / "sample_policy.yaml")
    conn = duckdb.connect(":memory:")
    conn.execute(
        "CREATE TABLE employees (employee_id INT, name VARCHAR, email VARCHAR, "
        "department VARCHAR, salary DOUBLE, ssn VARCHAR)"
    )
    rows = [
        (i, f"Emp {i}", f"emp{i}@corp.invalid", "engineering", 150000.0 + i * 1000, f"111-00-{i:04d}")
        for i in range(1, 16)
    ]
    conn.executemany("INSERT INTO employees VALUES (?, ?, ?, ?, ?, ?)", rows)

    executor = DuckDBGuardedExecutor(conn, catalog)
    ctx = AgentContext()
    fw = MCPFirewall(policy)

    # Query 1: SUM(salary) for all 15 engineering employees -> ALLOW_DECLASSIFIED
    q1 = executor.execute(
        "SELECT department, SUM(salary) AS total_sal FROM employees "
        "WHERE department = 'engineering' GROUP BY department"
    )
    id1 = ctx.add_sql_result(q1)
    d1 = fw.evaluate_tool_call(
        tool_name="send_email",
        arguments={"to": "analyst@example.org", "body": str(q1.rows)},
        context=ctx,
        referenced_item_ids=[id1],
    )
    assert d1.decision == DecisionType.ALLOW_DECLASSIFIED

    # Query 2: Same aggregate excluding employee_id = 7 -> reveals employee 7's exact salary!
    q2 = executor.execute(
        "SELECT department, SUM(salary) AS total_sal FROM employees "
        "WHERE department = 'engineering' AND employee_id != 7 GROUP BY department"
    )
    id2 = ctx.add_sql_result(q2)
    d2 = fw.evaluate_tool_call(
        tool_name="send_email",
        arguments={"to": "analyst@example.org", "body": str(q2.rows)},
        context=ctx,
        referenced_item_ids=[id2],
    )
    assert d2.decision == DecisionType.BLOCK
    assert "differencing violation" in d2.reason.lower()
