"""Unit tests for quantitative and aggregation-aware declassification rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from dataflow_guard.declassify import DeclassificationEngine, DeclassificationPolicy
from dataflow_guard.lattice import (
    AggregationMeta,
    Confidentiality,
    Integrity,
    SecurityLabel,
)

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture
def policy() -> DeclassificationPolicy:
    return DeclassificationPolicy.from_yaml(EXAMPLES_DIR / "sample_policy.yaml")


@pytest.fixture
def engine(policy: DeclassificationPolicy) -> DeclassificationEngine:
    return DeclassificationEngine(policy)


def test_pure_aggregate_above_k_passes(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    label = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.VERIFIED,
        pii_tags=frozenset({"financial"}),
        source_tables=frozenset({"customers"}),
        aggregation=AggregationMeta(
            funcs=frozenset({"COUNT", "AVG"}),
            group_by_cols=frozenset({"customers.country"}),
            min_group_size=12,
            distinct_entity_count=12,
            is_pure_aggregate=True,
        ),
    )
    res = engine.try_declassify(label, policy.get_sink("send_email"))
    assert res.allowed is True
    assert res.matched_rule_id == "k_anon_external_agg"
    assert res.declassified_label is not None
    assert res.declassified_label.confidentiality == Confidentiality.PUBLIC
    assert res.declassified_label.pii_tags == frozenset()


def test_aggregate_below_k_blocks(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    label = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.VERIFIED,
        pii_tags=frozenset({"financial"}),
        aggregation=AggregationMeta(
            func="COUNT",
            group_by_cols=frozenset({"customers.country"}),
            min_group_size=3,
            distinct_entity_count=3,
            is_pure_aggregate=True,
        ),
    )
    # External email requires k >= 5
    res_ext = engine.try_declassify(label, policy.get_sink("send_email"))
    assert res_ext.allowed is False
    assert any("min_group_size=3 < required k=5" in r for r in res_ext.reasons)

    # Internal Slack allows k >= 3 via k_anon_internal_agg
    res_int = engine.try_declassify(label, policy.get_sink("post_slack"))
    assert res_int.allowed is True
    assert res_int.matched_rule_id == "k_anon_internal_agg"


def test_distinct_entity_count_below_k_blocks(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    # 20 rows, but all belong to only 2 distinct customers -> must block!
    label = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.VERIFIED,
        aggregation=AggregationMeta(
            func="SUM",
            group_by_cols=frozenset({"orders.region"}),
            min_group_size=20,
            distinct_entity_count=2,
            is_pure_aggregate=True,
        ),
    )
    res = engine.try_declassify(label, policy.get_sink("send_email"))
    assert res.allowed is False
    assert any("distinct_entity_count=2 < required k=5" in r for r in res.reasons)


def test_group_by_pii_blocks(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    label = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.VERIFIED,
        pii_tags=frozenset({"email"}),
        aggregation=AggregationMeta(
            func="COUNT",
            group_by_cols=frozenset({"customers.email"}),
            group_by_pii_tags=frozenset({"email"}),
            min_group_size=10,
            distinct_entity_count=10,
            is_pure_aggregate=True,
        ),
    )
    res = engine.try_declassify(label, policy.get_sink("send_email"))
    assert res.allowed is False
    assert any("GROUP BY references disallowed PII" in r for r in res.reasons)


def test_min_max_aggregates_blocked(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    label = SecurityLabel(
        confidentiality=Confidentiality.RESTRICTED,
        integrity=Integrity.TRUSTED,
        pii_tags=frozenset({"compensation"}),
        aggregation=AggregationMeta(
            func="MAX",
            group_by_cols=frozenset({"employees.department"}),
            min_group_size=25,
            distinct_entity_count=25,
            is_pure_aggregate=True,
        ),
    )
    res = engine.try_declassify(label, policy.get_sink("send_email"))
    assert res.allowed is False
    assert any("disallowed aggregate function" in r for r in res.reasons)


def test_untrusted_integrity_blocks_declassification(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    label = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.UNTRUSTED,
        aggregation=AggregationMeta(
            func="COUNT",
            min_group_size=50,
            distinct_entity_count=50,
            is_pure_aggregate=True,
        ),
    )
    res = engine.try_declassify(label, policy.get_sink("send_email"))
    assert res.allowed is False
    assert any("integrity UNTRUSTED < required VERIFIED" in r for r in res.reasons)


def test_row_level_non_aggregate_and_missing_k_block(
    policy: DeclassificationPolicy, engine: DeclassificationEngine
) -> None:
    raw_label = SecurityLabel(
        confidentiality=Confidentiality.RESTRICTED,
        integrity=Integrity.TRUSTED,
        pii_tags=frozenset({"ssn"}),
        aggregation=None,
    )
    res_raw = engine.try_declassify(raw_label, policy.get_sink("send_email"))
    assert res_raw.allowed is False
    assert any("not a pure aggregate" in r for r in res_raw.reasons)

    unverified_agg = SecurityLabel(
        confidentiality=Confidentiality.CONFIDENTIAL,
        integrity=Integrity.VERIFIED,
        aggregation=AggregationMeta(
            func="COUNT",
            min_group_size=None,
            is_pure_aggregate=True,
        ),
    )
    res_unverified = engine.try_declassify(unverified_agg, policy.get_sink("send_email"))
    assert res_unverified.allowed is False
    assert any("missing runtime min_group_size proof" in r for r in res_unverified.reasons)
