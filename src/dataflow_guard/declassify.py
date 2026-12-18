"""Declarative quantitative and aggregation-aware declassification engine.

Permits controlled downgrading of confidentiality labels (e.g., CONFIDENTIAL -> PUBLIC)
only when strict structural, integrity, PII-grouping, and runtime k-anonymity
preconditions hold.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from dataflow_guard.lattice import Confidentiality, Integrity, SecurityLabel


class SinkPolicy(BaseModel):
    """Security policy for an outbound MCP tool sink."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    sink_scope: str = "external"
    max_confidentiality: Confidentiality = Confidentiality.PUBLIC
    min_integrity: Integrity = Integrity.TRUSTED
    allowed_pii_tags: frozenset[str] = Field(default_factory=frozenset)
    description: str = ""

    @field_validator("max_confidentiality", mode="before")
    @classmethod
    def _parse_conf(cls, value: Any) -> Confidentiality:
        return Confidentiality.from_str(value)

    @field_validator("min_integrity", mode="before")
    @classmethod
    def _parse_integ(cls, value: Any) -> Integrity:
        return Integrity.from_str(value)

    @field_validator("allowed_pii_tags", mode="before")
    @classmethod
    def _parse_tags(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        return frozenset(str(t).strip().lower() for t in value if str(t).strip())

    def pii_tags_allowed(self, tags: frozenset[str]) -> bool:
        if not tags:
            return True
        if "*" in self.allowed_pii_tags:
            return True
        return tags.issubset(self.allowed_pii_tags)


class DeclassificationRule(BaseModel):
    """Declarative rule permitting bounded declassification under quantitative guards."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    description: str = ""
    source_max_confidentiality: Confidentiality = Confidentiality.RESTRICTED
    target_confidentiality: Confidentiality = Confidentiality.PUBLIC
    allowed_sink_scopes: frozenset[str] = Field(default_factory=frozenset)
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    require_pure_aggregate: bool = True
    allowed_aggregates: frozenset[str] = Field(default_factory=lambda: frozenset({"COUNT", "SUM", "AVG"}))
    min_k: int = 5
    disallowed_pii_in_group_by: frozenset[str] = Field(default_factory=frozenset)
    strip_pii_tags: bool = True
    require_min_integrity: Integrity = Integrity.VERIFIED

    @field_validator("source_max_confidentiality", "target_confidentiality", mode="before")
    @classmethod
    def _parse_conf(cls, value: Any) -> Confidentiality:
        return Confidentiality.from_str(value)

    @field_validator("require_min_integrity", mode="before")
    @classmethod
    def _parse_integ(cls, value: Any) -> Integrity:
        return Integrity.from_str(value)

    @field_validator("allowed_aggregates", mode="before")
    @classmethod
    def _parse_aggs(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        return frozenset(str(a).strip().upper() for a in value if str(a).strip())

    @field_validator("allowed_sink_scopes", "allowed_tools", "disallowed_pii_in_group_by", mode="before")
    @classmethod
    def _parse_lower_set(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        return frozenset(str(v).strip().lower() for v in value if str(v).strip())


class DeclassificationPolicy:
    """Container for outbound sink policies and ordered declassification rules."""

    def __init__(
        self,
        sinks: Mapping[str, SinkPolicy],
        rules: list[DeclassificationRule],
        default_sink: SinkPolicy | None = None,
    ) -> None:
        self.sinks: dict[str, SinkPolicy] = {k.lower(): v for k, v in sinks.items()}
        self.rules: list[DeclassificationRule] = list(rules)
        self.default_sink: SinkPolicy = default_sink or SinkPolicy(
            tool_name="__default__",
            sink_scope="external",
            max_confidentiality=Confidentiality.PUBLIC,
            min_integrity=Integrity.TRUSTED,
            allowed_pii_tags=frozenset(),
            description="Fail-closed default sink policy",
        )

    def get_sink(self, tool_name: str) -> SinkPolicy:
        key = tool_name.lower()
        if key in self.sinks:
            return self.sinks[key]
        return SinkPolicy(
            tool_name=tool_name,
            sink_scope=self.default_sink.sink_scope,
            max_confidentiality=self.default_sink.max_confidentiality,
            min_integrity=self.default_sink.min_integrity,
            allowed_pii_tags=self.default_sink.allowed_pii_tags,
            description=self.default_sink.description,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeclassificationPolicy:
        default_raw = data.get("default_sink", {}) or {}
        default_sink = SinkPolicy(
            tool_name="__default__",
            sink_scope=default_raw.get("sink_scope", "external"),
            max_confidentiality=default_raw.get("max_confidentiality", "PUBLIC"),
            min_integrity=default_raw.get("min_integrity", "TRUSTED"),
            allowed_pii_tags=default_raw.get("allowed_pii_tags", ()),
            description=default_raw.get("description", "Fail-closed default sink policy"),
        )

        sinks: dict[str, SinkPolicy] = {}
        for tool_name, s_cfg in (data.get("sinks", {}) or {}).items():
            s_cfg = s_cfg or {}
            sinks[tool_name.lower()] = SinkPolicy(
                tool_name=tool_name,
                sink_scope=s_cfg.get("sink_scope", "external"),
                max_confidentiality=s_cfg.get("max_confidentiality", "PUBLIC"),
                min_integrity=s_cfg.get("min_integrity", "TRUSTED"),
                allowed_pii_tags=s_cfg.get("allowed_pii_tags", ()),
                description=s_cfg.get("description", ""),
            )

        rules = [
            DeclassificationRule(**r_cfg)
            for r_cfg in (data.get("declassification_rules", []) or [])
        ]

        return cls(sinks=sinks, rules=rules, default_sink=default_sink)

    @classmethod
    def from_yaml(cls, path: str | Path) -> DeclassificationPolicy:
        content = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(content) or {}
        return cls.from_dict(data)


@dataclass(frozen=True)
class DeclassificationResult:
    """Outcome of attempting to declassify a SecurityLabel for a target sink."""

    allowed: bool
    matched_rule_id: str | None = None
    declassified_label: SecurityLabel | None = None
    reasons: tuple[str, ...] = field(default_factory=tuple)


class DeclassificationEngine:
    """Evaluates declassification rules against labeled data and target sinks."""

    def __init__(self, policy: DeclassificationPolicy) -> None:
        self.policy = policy

    def try_declassify(self, label: SecurityLabel, sink: SinkPolicy) -> DeclassificationResult:
        """Attempt to match a declassification rule that permits label to flow to sink."""
        if not self.policy.rules:
            return DeclassificationResult(
                allowed=False,
                reasons=("No declassification rules configured.",),
            )

        failure_reasons: list[str] = []

        for rule in self.policy.rules:
            ok, reason, downgraded = self._evaluate_rule(rule, label, sink)
            if ok and downgraded is not None:
                return DeclassificationResult(
                    allowed=True,
                    matched_rule_id=rule.rule_id,
                    declassified_label=downgraded,
                    reasons=(reason,),
                )
            failure_reasons.append(f"[{rule.rule_id}] {reason}")

        return DeclassificationResult(
            allowed=False,
            matched_rule_id=None,
            declassified_label=None,
            reasons=tuple(failure_reasons),
        )

    def _evaluate_rule(
        self,
        rule: DeclassificationRule,
        label: SecurityLabel,
        sink: SinkPolicy,
    ) -> tuple[bool, str, SecurityLabel | None]:
        # 1. Scope and tool applicability
        if rule.allowed_sink_scopes and sink.sink_scope.lower() not in rule.allowed_sink_scopes:
            return (
                False,
                f"sink scope {sink.sink_scope!r} not in allowed scopes {sorted(rule.allowed_sink_scopes)}",
                None,
            )
        if rule.allowed_tools and sink.tool_name.lower() not in rule.allowed_tools:
            return (
                False,
                f"tool {sink.tool_name!r} not in allowed tools {sorted(rule.allowed_tools)}",
                None,
            )

        # 2. Integrity precondition (blocks untrusted/injected queries from declassifying)
        required_integrity = Integrity(max(rule.require_min_integrity, sink.min_integrity))
        if label.integrity < required_integrity:
            return (
                False,
                f"integrity {label.integrity.name} < required {required_integrity.name}",
                None,
            )

        # 3. Confidentiality bounds
        if label.confidentiality > rule.source_max_confidentiality:
            return (
                False,
                f"source confidentiality {label.confidentiality.name} exceeds rule max {rule.source_max_confidentiality.name}",
                None,
            )
        effective_target_conf = Confidentiality(min(label.confidentiality, rule.target_confidentiality))
        if effective_target_conf > sink.max_confidentiality:
            return (
                False,
                f"rule target confidentiality {effective_target_conf.name} > sink max {sink.max_confidentiality.name}",
                None,
            )

        # 4. Pure aggregate & quantitative k-anonymity guards
        remaining_pii = label.pii_tags
        if rule.require_pure_aggregate:
            agg = label.aggregation
            if agg is None or not agg.is_pure_aggregate:
                return (
                    False,
                    "data is not a pure aggregate (row-level or mixed output cannot be declassified)",
                    None,
                )

            if not agg.funcs:
                return (
                    False,
                    "aggregate metadata missing aggregate function provenance",
                    None,
                )

            disallowed_funcs = agg.funcs - rule.allowed_aggregates
            if disallowed_funcs:
                return (
                    False,
                    f"disallowed aggregate function(s) {sorted(disallowed_funcs)}; allowed={sorted(rule.allowed_aggregates)}",
                    None,
                )

            forbidden_gb_pii = agg.group_by_pii_tags & rule.disallowed_pii_in_group_by
            if forbidden_gb_pii:
                return (
                    False,
                    f"GROUP BY references disallowed PII tag(s): {sorted(forbidden_gb_pii)}",
                    None,
                )

            if agg.min_group_size is None:
                return (
                    False,
                    f"missing runtime min_group_size proof (required k >= {rule.min_k})",
                    None,
                )
            if agg.min_group_size < rule.min_k:
                return (
                    False,
                    f"min_group_size={agg.min_group_size} < required k={rule.min_k}",
                    None,
                )

            if agg.distinct_entity_count is not None and agg.distinct_entity_count < rule.min_k:
                return (
                    False,
                    f"distinct_entity_count={agg.distinct_entity_count} < required k={rule.min_k}",
                    None,
                )

            if rule.strip_pii_tags:
                remaining_pii = agg.group_by_pii_tags
        elif rule.strip_pii_tags:
            remaining_pii = frozenset()

        # 5. Verify remaining PII tags are acceptable to the sink
        if not sink.pii_tags_allowed(remaining_pii):
            disallowed = sorted(remaining_pii - sink.allowed_pii_tags)
            return (
                False,
                f"remaining PII tag(s) {disallowed} not permitted by sink {sink.tool_name!r}",
                None,
            )

        downgraded = SecurityLabel(
            confidentiality=effective_target_conf,
            integrity=label.integrity,
            pii_tags=remaining_pii,
            source_tables=label.source_tables,
            source_columns=label.source_columns,
            row_predicates=label.row_predicates,
            aggregation=label.aggregation,
        )

        k_detail = ""
        if label.aggregation and label.aggregation.min_group_size is not None:
            k_detail = f" (min_group_size={label.aggregation.min_group_size}"
            if label.aggregation.distinct_entity_count is not None:
                k_detail += f", distinct_entities={label.aggregation.distinct_entity_count}"
            k_detail += f" >= k={rule.min_k})"

        return (
            True,
            f"Declassified {label.confidentiality.name} -> {effective_target_conf.name} via rule '{rule.rule_id}'{k_detail}",
            downgraded,
        )
