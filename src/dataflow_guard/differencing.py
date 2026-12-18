r"""Stateful multi-query differencing guard for quantitative declassification.

Defeats overlapping-cohort reconstruction attacks (e.g., querying COUNT/SUM over
a cohort S1 and then over S2 = S1 \ {target}) by tracking hashed entity-key sets
of prior declassified releases within a session and blocking any new release whose
set difference or symmetric difference with a prior overlapping cohort falls below k.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field


def hash_entity_id(value: object) -> str:
    """Return a compact, non-reversible blake2b digest for an entity key."""
    raw = str(value).encode("utf-8")
    return hashlib.blake2b(raw, digest_size=8).hexdigest()


@dataclass(frozen=True)
class CohortFingerprint:
    """Hashed entity-key cohort underlying an aggregated SQL query."""

    table_scope: frozenset[str]
    entity_hashes: frozenset[str] = field(default_factory=frozenset)
    query_id: str = ""

    @classmethod
    def from_raw_ids(
        cls,
        table_scope: Iterable[str],
        raw_ids: Iterable[object],
        query_id: str = "",
    ) -> CohortFingerprint:
        return cls(
            table_scope=frozenset(t.lower() for t in table_scope),
            entity_hashes=frozenset(hash_entity_id(v) for v in raw_ids),
            query_id=query_id,
        )


@dataclass(frozen=True)
class DifferencingCheckResult:
    """Outcome of checking a candidate cohort against prior declassified releases."""

    allowed: bool
    violating_prior_id: str | None = None
    diff_left: int = 0
    diff_right: int = 0
    symmetric_diff: int = 0
    reason: str = ""


class DifferencingGuard:
    """Session-scoped tracker preventing <k differencing across declassified aggregates."""

    def __init__(self) -> None:
        self._history: list[CohortFingerprint] = []

    @property
    def release_count(self) -> int:
        return len(self._history)

    def reset(self) -> None:
        self._history.clear()

    def check(self, candidate: CohortFingerprint, min_k: int) -> DifferencingCheckResult:
        """Verify that releasing candidate does not isolate < min_k entities via differencing."""
        if not candidate.entity_hashes or min_k <= 1:
            return DifferencingCheckResult(allowed=True, reason="No differencing conflict.")

        for idx, prior in enumerate(self._history):
            if prior.table_scope != candidate.table_scope:
                continue
            if prior.entity_hashes == candidate.entity_hashes:
                # Releasing the exact same cohort yields zero new differencing information.
                continue

            overlap = len(prior.entity_hashes & candidate.entity_hashes)
            if overlap == 0:
                continue

            diff_left = len(candidate.entity_hashes - prior.entity_hashes)
            diff_right = len(prior.entity_hashes - candidate.entity_hashes)
            sym_diff = diff_left + diff_right

            if (0 < diff_left < min_k) or (0 < diff_right < min_k) or (0 < sym_diff < min_k):
                prior_label = prior.query_id or f"release_{idx + 1}"
                return DifferencingCheckResult(
                    allowed=False,
                    violating_prior_id=prior_label,
                    diff_left=diff_left,
                    diff_right=diff_right,
                    symmetric_diff=sym_diff,
                    reason=(
                        f"Multi-query differencing violation against prior release '{prior_label}': "
                        rf"|S_new\S_prior|={diff_left}, |S_prior\S_new|={diff_right}, "
                        f"|S_new△S_prior|={sym_diff} < required k={min_k}"
                    ),
                )

        return DifferencingCheckResult(allowed=True, reason="No differencing conflict.")

    def record_release(self, cohort: CohortFingerprint) -> None:
        """Record a declassified cohort once its outbound release has been approved."""
        if cohort.entity_hashes:
            self._history.append(cohort)
