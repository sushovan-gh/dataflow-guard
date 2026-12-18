"""Confidentiality x Integrity security lattice for DataFlowGuard.

Implements a bounded product lattice (L, <=, join):
  - Confidentiality (Bell-LaPadula): PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED
    Information flows upward (src.C <= dst.C); join takes max.
  - Integrity (Biba): UNTRUSTED < VERIFIED < TRUSTED
    Information flows downward (src.I >= dst.I); join takes min.

Thus L1 flows_to L2 iff (L1.C <= L2.C) and (L1.I >= L2.I).
Bottom element: (PUBLIC, TRUSTED). Top element: (RESTRICTED, UNTRUSTED).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Confidentiality(IntEnum):
    """Ordered confidentiality levels (higher = more sensitive)."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def from_str(cls, value: str | Confidentiality) -> Confidentiality:
        if isinstance(value, cls):
            return value
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(m.name for m in cls)
            raise ValueError(f"Unknown confidentiality level {value!r}; expected one of: {valid}") from exc


class Integrity(IntEnum):
    """Ordered integrity levels (higher = more trustworthy)."""

    UNTRUSTED = 0
    VERIFIED = 1
    TRUSTED = 2

    @classmethod
    def from_str(cls, value: str | Integrity) -> Integrity:
        if isinstance(value, cls):
            return value
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(m.name for m in cls)
            raise ValueError(f"Unknown integrity level {value!r}; expected one of: {valid}") from exc


@dataclass(frozen=True)
class AggregationMeta:
    """Quantitative and structural metadata for aggregated query outputs."""

    func: str | None = None
    funcs: frozenset[str] = field(default_factory=frozenset)
    group_by_cols: frozenset[str] = field(default_factory=frozenset)
    group_by_pii_tags: frozenset[str] = field(default_factory=frozenset)
    min_group_size: int | None = None
    distinct_entity_count: int | None = None
    is_pure_aggregate: bool = False

    def __post_init__(self) -> None:
        normalized_funcs = frozenset(f.strip().upper() for f in self.funcs if f and f.strip())
        normalized_func = self.func.strip().upper() if isinstance(self.func, str) and self.func.strip() else None

        if normalized_func and not normalized_funcs and normalized_func != "COMPOSITE":
            normalized_funcs = frozenset({normalized_func})
        elif not normalized_func and normalized_funcs:
            normalized_func = next(iter(normalized_funcs)) if len(normalized_funcs) == 1 else "COMPOSITE"

        object.__setattr__(self, "func", normalized_func)
        object.__setattr__(self, "funcs", normalized_funcs)
        object.__setattr__(self, "group_by_cols", frozenset(self.group_by_cols))
        object.__setattr__(self, "group_by_pii_tags", frozenset(self.group_by_pii_tags))

    def to_dict(self) -> dict[str, Any]:
        return {
            "func": self.func,
            "funcs": sorted(self.funcs),
            "group_by_cols": sorted(self.group_by_cols),
            "group_by_pii_tags": sorted(self.group_by_pii_tags),
            "min_group_size": self.min_group_size,
            "distinct_entity_count": self.distinct_entity_count,
            "is_pure_aggregate": self.is_pure_aggregate,
        }


@dataclass(frozen=True)
class SecurityLabel:
    """Immutable fine-grained information-flow label attached to data artifacts."""

    confidentiality: Confidentiality = Confidentiality.PUBLIC
    integrity: Integrity = Integrity.TRUSTED
    pii_tags: frozenset[str] = field(default_factory=frozenset)
    source_tables: frozenset[str] = field(default_factory=frozenset)
    source_columns: frozenset[str] = field(default_factory=frozenset)
    row_predicates: frozenset[str] = field(default_factory=frozenset)
    aggregation: AggregationMeta | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "confidentiality", Confidentiality.from_str(self.confidentiality))
        object.__setattr__(self, "integrity", Integrity.from_str(self.integrity))
        object.__setattr__(self, "pii_tags", frozenset(self.pii_tags))
        object.__setattr__(self, "source_tables", frozenset(self.source_tables))
        object.__setattr__(self, "source_columns", frozenset(self.source_columns))
        object.__setattr__(self, "row_predicates", frozenset(self.row_predicates))

    def with_aggregation(self, aggregation: AggregationMeta | None) -> SecurityLabel:
        return SecurityLabel(
            confidentiality=self.confidentiality,
            integrity=self.integrity,
            pii_tags=self.pii_tags,
            source_tables=self.source_tables,
            source_columns=self.source_columns,
            row_predicates=self.row_predicates,
            aggregation=aggregation,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidentiality": self.confidentiality.name,
            "integrity": self.integrity.name,
            "pii_tags": sorted(self.pii_tags),
            "source_tables": sorted(self.source_tables),
            "source_columns": sorted(self.source_columns),
            "row_predicates": sorted(self.row_predicates),
            "aggregation": self.aggregation.to_dict() if self.aggregation else None,
        }


BOTTOM_LABEL = SecurityLabel(
    confidentiality=Confidentiality.PUBLIC,
    integrity=Integrity.TRUSTED,
)

TOP_LABEL = SecurityLabel(
    confidentiality=Confidentiality.RESTRICTED,
    integrity=Integrity.UNTRUSTED,
)


def _join_aggregation(a: AggregationMeta | None, b: AggregationMeta | None) -> AggregationMeta | None:
    """Conservatively combine aggregation metadata across a lattice join.

    Pure-aggregate status is preserved only when both operands are pure aggregates.
    Mixing a pure aggregate with any raw/non-aggregated label drops the aggregate proof.
    """
    if a is None or b is None:
        return None
    if not (a.is_pure_aggregate and b.is_pure_aggregate):
        return None

    funcs = a.funcs | b.funcs
    func = next(iter(funcs)) if len(funcs) == 1 else ("COMPOSITE" if funcs else None)

    min_group_size: int | None
    if a.min_group_size is not None and b.min_group_size is not None:
        min_group_size = min(a.min_group_size, b.min_group_size)
    else:
        min_group_size = None

    distinct_entity_count: int | None
    if a.distinct_entity_count is not None and b.distinct_entity_count is not None:
        distinct_entity_count = min(a.distinct_entity_count, b.distinct_entity_count)
    else:
        distinct_entity_count = None

    return AggregationMeta(
        func=func,
        funcs=funcs,
        group_by_cols=a.group_by_cols | b.group_by_cols,
        group_by_pii_tags=a.group_by_pii_tags | b.group_by_pii_tags,
        min_group_size=min_group_size,
        distinct_entity_count=distinct_entity_count,
        is_pure_aggregate=True,
    )


def join(a: SecurityLabel, b: SecurityLabel) -> SecurityLabel:
    """Compute the least upper bound (LUB) of two security labels."""
    return SecurityLabel(
        confidentiality=Confidentiality(max(a.confidentiality, b.confidentiality)),
        integrity=Integrity(min(a.integrity, b.integrity)),
        pii_tags=a.pii_tags | b.pii_tags,
        source_tables=a.source_tables | b.source_tables,
        source_columns=a.source_columns | b.source_columns,
        row_predicates=a.row_predicates | b.row_predicates,
        aggregation=_join_aggregation(a.aggregation, b.aggregation),
    )


def join_all(labels: Iterable[SecurityLabel]) -> SecurityLabel:
    """Compute the join of an iterable of labels; returns BOTTOM_LABEL if empty."""
    iterator = iter(labels)
    try:
        acc = next(iterator)
    except StopIteration:
        return BOTTOM_LABEL
    for lbl in iterator:
        acc = join(acc, lbl)
    return acc


def flows_to(src: SecurityLabel, dst: SecurityLabel) -> bool:
    """Return True iff information with label src may flow to a sink/target dst.

    Follows the Denning/Biba partial order:
      - Confidentiality may only stay equal or increase: src.C <= dst.C
      - Integrity may only stay equal or decrease: src.I >= dst.I
    """
    return src.confidentiality <= dst.confidentiality and src.integrity >= dst.integrity


def label_from_dict(data: Mapping[str, Any]) -> SecurityLabel:
    """Deserialize a SecurityLabel from a plain dictionary."""
    agg_raw = data.get("aggregation")
    agg: AggregationMeta | None = None
    if isinstance(agg_raw, Mapping):
        agg = AggregationMeta(
            func=agg_raw.get("func"),
            funcs=frozenset(agg_raw.get("funcs", ())),
            group_by_cols=frozenset(agg_raw.get("group_by_cols", ())),
            group_by_pii_tags=frozenset(agg_raw.get("group_by_pii_tags", ())),
            min_group_size=agg_raw.get("min_group_size"),
            distinct_entity_count=agg_raw.get("distinct_entity_count"),
            is_pure_aggregate=bool(agg_raw.get("is_pure_aggregate", False)),
        )

    return SecurityLabel(
        confidentiality=Confidentiality.from_str(data.get("confidentiality", "PUBLIC")),
        integrity=Integrity.from_str(data.get("integrity", "TRUSTED")),
        pii_tags=frozenset(data.get("pii_tags", ())),
        source_tables=frozenset(data.get("source_tables", ())),
        source_columns=frozenset(data.get("source_columns", ())),
        row_predicates=frozenset(data.get("row_predicates", ())),
        aggregation=agg,
    )
