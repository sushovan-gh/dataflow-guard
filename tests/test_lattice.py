"""Unit tests for the Confidentiality x Integrity security lattice."""

from __future__ import annotations

from itertools import product

import pytest

from dataflow_guard.lattice import (
    BOTTOM_LABEL,
    TOP_LABEL,
    AggregationMeta,
    Confidentiality,
    Integrity,
    SecurityLabel,
    flows_to,
    join,
    join_all,
    label_from_dict,
)


def _all_basic_labels() -> list[SecurityLabel]:
    return [
        SecurityLabel(confidentiality=c, integrity=i)
        for c, i in product(Confidentiality, Integrity)
    ]


def test_enum_ordering_and_parsing() -> None:
    assert Confidentiality.PUBLIC < Confidentiality.INTERNAL < Confidentiality.CONFIDENTIAL < Confidentiality.RESTRICTED
    assert Integrity.UNTRUSTED < Integrity.VERIFIED < Integrity.TRUSTED
    assert Confidentiality.from_str("confidential") == Confidentiality.CONFIDENTIAL
    assert Integrity.from_str("verified") == Integrity.VERIFIED
    with pytest.raises(ValueError):
        Confidentiality.from_str("SECRET")
    with pytest.raises(ValueError):
        Integrity.from_str("HIGH")


def test_flows_to_partial_order_laws() -> None:
    labels = _all_basic_labels()
    # Reflexivity and bottom/top bounds
    for a in labels:
        assert flows_to(a, a)
        assert flows_to(BOTTOM_LABEL, a)
        assert flows_to(a, TOP_LABEL)

    # Antisymmetry
    for a in labels:
        for b in labels:
            if flows_to(a, b) and flows_to(b, a):
                assert a.confidentiality == b.confidentiality
                assert a.integrity == b.integrity

    # Transitivity
    for a in labels:
        for b in labels:
            for c in labels:
                if flows_to(a, b) and flows_to(b, c):
                    assert flows_to(a, c)


def test_flows_to_confidentiality_and_integrity_directions() -> None:
    pub_trusted = SecurityLabel(Confidentiality.PUBLIC, Integrity.TRUSTED)
    conf_trusted = SecurityLabel(Confidentiality.CONFIDENTIAL, Integrity.TRUSTED)
    pub_untrusted = SecurityLabel(Confidentiality.PUBLIC, Integrity.UNTRUSTED)

    # Confidentiality flows upward only
    assert flows_to(pub_trusted, conf_trusted)
    assert not flows_to(conf_trusted, pub_trusted)

    # Integrity flows downward only (trusted -> untrusted ok; untrusted -> trusted blocked)
    assert flows_to(pub_trusted, pub_untrusted)
    assert not flows_to(pub_untrusted, pub_trusted)


def test_join_algebraic_laws() -> None:
    a = SecurityLabel(
        Confidentiality.INTERNAL,
        Integrity.TRUSTED,
        pii_tags=frozenset({"email"}),
        source_tables=frozenset({"customers"}),
    )
    b = SecurityLabel(
        Confidentiality.CONFIDENTIAL,
        Integrity.UNTRUSTED,
        pii_tags=frozenset({"name"}),
        source_tables=frozenset({"support_tickets"}),
    )
    c = SecurityLabel(
        Confidentiality.RESTRICTED,
        Integrity.VERIFIED,
        pii_tags=frozenset({"ssn"}),
        source_tables=frozenset({"employees"}),
    )

    # Idempotence
    assert join(a, a) == a
    assert join(b, b) == b

    # Commutativity
    assert join(a, b) == join(b, a)
    assert join(b, c) == join(c, b)

    # Associativity
    assert join(join(a, b), c) == join(a, join(b, c))

    # LUB properties
    ab = join(a, b)
    assert ab.confidentiality == Confidentiality.CONFIDENTIAL
    assert ab.integrity == Integrity.UNTRUSTED
    assert ab.pii_tags == frozenset({"email", "name"})
    assert flows_to(a, ab)
    assert flows_to(b, ab)


def test_join_aggregation_semantics() -> None:
    agg1 = SecurityLabel(
        Confidentiality.CONFIDENTIAL,
        Integrity.VERIFIED,
        aggregation=AggregationMeta(
            func="COUNT",
            group_by_cols=frozenset({"customers.country"}),
            min_group_size=10,
            distinct_entity_count=10,
            is_pure_aggregate=True,
        ),
    )
    agg2 = SecurityLabel(
        Confidentiality.INTERNAL,
        Integrity.VERIFIED,
        aggregation=AggregationMeta(
            func="AVG",
            group_by_cols=frozenset({"customers.country"}),
            min_group_size=6,
            distinct_entity_count=5,
            is_pure_aggregate=True,
        ),
    )
    raw = SecurityLabel(
        Confidentiality.PUBLIC,
        Integrity.VERIFIED,
        source_tables=frozenset({"orders"}),
    )

    # Pure + Pure preserves pure aggregate with conservative min cardinality
    combined = join(agg1, agg2)
    assert combined.aggregation is not None
    assert combined.aggregation.is_pure_aggregate is True
    assert combined.aggregation.funcs == frozenset({"COUNT", "AVG"})
    assert combined.aggregation.func == "COMPOSITE"
    assert combined.aggregation.min_group_size == 6
    assert combined.aggregation.distinct_entity_count == 5

    # Pure + Non-aggregate conservatively drops aggregation proof
    mixed = join(agg1, raw)
    assert mixed.aggregation is None

    # Associativity holds when mixing aggregates and raw labels
    assert join(join(agg1, agg2), raw) == join(agg1, join(agg2, raw))


def test_join_all_and_serialization_roundtrip() -> None:
    assert join_all([]) == BOTTOM_LABEL

    agg_lbl = SecurityLabel(
        Confidentiality.CONFIDENTIAL,
        Integrity.VERIFIED,
        pii_tags=frozenset({"financial"}),
        source_tables=frozenset({"customers"}),
        source_columns=frozenset({"customers.annual_income"}),
        row_predicates=frozenset({"country = 'US'"}),
        aggregation=AggregationMeta(
            func="AVG",
            group_by_cols=frozenset({"customers.country"}),
            min_group_size=8,
            distinct_entity_count=8,
            is_pure_aggregate=True,
        ),
    )
    assert join_all([agg_lbl]) == agg_lbl

    roundtripped = label_from_dict(agg_lbl.to_dict())
    assert roundtripped == agg_lbl
