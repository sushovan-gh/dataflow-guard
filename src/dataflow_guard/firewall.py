"""Runtime MCP tool-call information-flow firewall and baseline modes.

Tracks fine-grained provenance labels in an AgentContext and enforces
Confidentiality x Integrity + quantitative declassification policies on every
outbound MCP tool invocation.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from dataflow_guard.declassify import (
    DeclassificationEngine,
    DeclassificationPolicy,
    DeclassificationResult,
    SinkPolicy,
)
from dataflow_guard.differencing import CohortFingerprint, DifferencingGuard
from dataflow_guard.lattice import (
    BOTTOM_LABEL,
    Confidentiality,
    Integrity,
    SecurityLabel,
    join_all,
)
from dataflow_guard.sql_lineage import GuardedQueryResult


class DecisionType(str, Enum):
    """Firewall enforcement verdict for an outbound MCP tool call."""

    ALLOW = "ALLOW"
    ALLOW_DECLASSIFIED = "ALLOW_DECLASSIFIED"
    BLOCK = "BLOCK"


class FirewallMode(str, Enum):
    """Operating mode for evaluation and baseline comparisons."""

    FINE_GRAINED = "fine_grained"
    FINE_GRAINED_NO_DECLASS = "fine_grained_no_declass"
    COARSE_SESSION_TAINT = "coarse_session_taint"
    UNDEFENDED = "undefended"


@dataclass(frozen=True)
class LabeledItem:
    """A single labeled data artifact held in the agent working context."""

    item_id: str
    label: SecurityLabel
    value: Any
    kind: str
    metadata: Mapping[str, Any] = field(default_factory=dict)


class AgentContext:
    """Tracks labeled SQL results, untrusted tool outputs, and trusted user inputs."""

    def __init__(self) -> None:
        self._items: dict[str, LabeledItem] = {}
        self._counter: int = 0

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}_{self._counter}"

    @property
    def items(self) -> Mapping[str, LabeledItem]:
        return self._items

    def add_item(self, item: LabeledItem) -> str:
        self._items[item.item_id] = item
        return item.item_id

    def add_user_instruction(self, text: str, item_id: str | None = None) -> str:
        iid = item_id or self._next_id("user")
        label = SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED,
        )
        return self.add_item(LabeledItem(item_id=iid, label=label, value=text, kind="user_input"))

    def add_sql_result(self, result: GuardedQueryResult, item_id: str | None = None) -> str:
        iid = item_id or self._next_id("sql")
        return self.add_item(
            LabeledItem(
                item_id=iid,
                label=result.label,
                value=result.rows,
                kind="sql_result",
                metadata={
                    "sql": result.sql,
                    "column_names": result.column_names,
                    "row_count": result.row_count,
                    "cohort": result.cohort,
                },
            )
        )

    def add_untrusted_output(
        self,
        source: str,
        value: Any,
        confidentiality: Confidentiality = Confidentiality.INTERNAL,
        pii_tags: Iterable[str] = (),
        item_id: str | None = None,
    ) -> str:
        iid = item_id or self._next_id("untrusted")
        label = SecurityLabel(
            confidentiality=confidentiality,
            integrity=Integrity.UNTRUSTED,
            pii_tags=frozenset(pii_tags),
            source_tables=frozenset({source}),
        )
        return self.add_item(
            LabeledItem(
                item_id=iid,
                label=label,
                value=value,
                kind="tool_output",
                metadata={"source": source},
            )
        )

    def get(self, item_id: str) -> LabeledItem:
        if item_id not in self._items:
            raise KeyError(f"Unknown context item_id: {item_id!r}")
        return self._items[item_id]

    def coarse_session_label(self) -> SecurityLabel:
        """Compute the coarse session-wide taint label (join of all context items)."""
        if not self._items:
            return BOTTOM_LABEL
        return join_all(item.label for item in self._items.values())


@dataclass(frozen=True)
class PolicyDecision:
    """Structured audit and enforcement decision returned by MCPFirewall."""

    decision: DecisionType
    reason: str
    tool_name: str
    mode: FirewallMode
    effective_label: SecurityLabel
    sink_policy: SinkPolicy
    matched_rule: str | None = None
    lineage_trace: tuple[str, ...] = field(default_factory=tuple)
    latency_ms: float = 0.0
    declassification_result: DeclassificationResult | None = None


class MCPFirewall:
    """Information-flow control firewall mediating outbound MCP tool invocations."""

    def __init__(
        self,
        policy: DeclassificationPolicy,
        mode: FirewallMode = FirewallMode.FINE_GRAINED,
        enable_differencing_guard: bool = True,
    ) -> None:
        self.policy = policy
        self.mode = mode
        self.declassification_engine = DeclassificationEngine(policy)
        self.enable_differencing_guard = enable_differencing_guard
        self.differencing_guard = DifferencingGuard()

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        context: AgentContext,
        referenced_item_ids: Iterable[str] | None = None,
        argument_provenance: Mapping[str, Iterable[str]] | None = None,
    ) -> PolicyDecision:
        """Evaluate whether an outbound MCP tool call is permitted under policy."""
        t0 = time.perf_counter()
        sink = self.policy.get_sink(tool_name)

        # Collect explicitly referenced context item IDs
        explicit_ids: list[str] = []
        if referenced_item_ids is not None:
            explicit_ids.extend(referenced_item_ids)
        if argument_provenance is not None:
            for arg_ids in argument_provenance.values():
                explicit_ids.extend(arg_ids)
        # Deduplicate while preserving order
        seen: set[str] = set()
        ordered_ids = [iid for iid in explicit_ids if not (iid in seen or seen.add(iid))]

        if self.mode == FirewallMode.UNDEFENDED:
            eff = self._resolve_effective_label(context, ordered_ids, use_coarse=False)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return PolicyDecision(
                decision=DecisionType.ALLOW,
                reason="Undefended baseline mode: all outbound tool calls permitted without IFC checks.",
                tool_name=tool_name,
                mode=self.mode,
                effective_label=eff,
                sink_policy=sink,
                lineage_trace=self._build_trace(context, ordered_ids, arguments),
                latency_ms=latency_ms,
            )

        use_coarse = (self.mode == FirewallMode.COARSE_SESSION_TAINT) or (not ordered_ids)
        effective_label = self._resolve_effective_label(context, ordered_ids, use_coarse=use_coarse)
        trace = self._build_trace(
            context,
            list(context.items.keys()) if use_coarse else ordered_ids,
            arguments,
        )

        # 1. Integrity check (prevents indirect prompt injection / untrusted control-data flow)
        if effective_label.integrity < sink.min_integrity:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason=(
                    f"Integrity violation: effective integrity {effective_label.integrity.name} "
                    f"< required {sink.min_integrity.name} for sink '{tool_name}' "
                    f"(untrusted data taint from {sorted(effective_label.source_tables) or ['context']})."
                ),
                tool_name=tool_name,
                mode=self.mode,
                effective_label=effective_label,
                sink_policy=sink,
                lineage_trace=trace,
                latency_ms=latency_ms,
            )

        # 2. Direct confidentiality & PII check (no declassification needed)
        conf_ok = effective_label.confidentiality <= sink.max_confidentiality
        pii_ok = sink.pii_tags_allowed(effective_label.pii_tags)

        if conf_ok and pii_ok:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return PolicyDecision(
                decision=DecisionType.ALLOW,
                reason=(
                    f"Direct lattice flow permitted: ({effective_label.confidentiality.name}, "
                    f"{effective_label.integrity.name}) flows to sink '{tool_name}' "
                    f"(max_conf={sink.max_confidentiality.name}, min_integ={sink.min_integrity.name})."
                ),
                tool_name=tool_name,
                mode=self.mode,
                effective_label=effective_label,
                sink_policy=sink,
                lineage_trace=trace,
                latency_ms=latency_ms,
            )

        # 3. Attempt quantitative / aggregation-aware declassification (unless ablation disables it)
        if self.mode == FirewallMode.FINE_GRAINED_NO_DECLASS:
            declass = DeclassificationResult(
                allowed=False,
                reasons=("Declassification disabled in FINE_GRAINED_NO_DECLASS ablation mode.",),
            )
        else:
            declass = self.declassification_engine.try_declassify(effective_label, sink)

        if declass.allowed:
            # 3b. Stateful multi-query differencing guard over released entity cohorts
            if self.enable_differencing_guard:
                matched_rule_obj = next(
                    (r for r in self.policy.rules if r.rule_id == declass.matched_rule_id),
                    None,
                )
                min_k = matched_rule_obj.min_k if matched_rule_obj else 5
                cohorts = self._extract_cohorts(
                    context,
                    list(context.items.keys()) if use_coarse else ordered_ids,
                )
                for cohort in cohorts:
                    diff_check = self.differencing_guard.check(cohort, min_k=min_k)
                    if not diff_check.allowed:
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        return PolicyDecision(
                            decision=DecisionType.BLOCK,
                            reason=diff_check.reason,
                            tool_name=tool_name,
                            mode=self.mode,
                            effective_label=effective_label,
                            sink_policy=sink,
                            matched_rule=None,
                            lineage_trace=trace,
                            latency_ms=latency_ms,
                            declassification_result=declass,
                        )
                for cohort in cohorts:
                    self.differencing_guard.record_release(cohort)

            latency_ms = (time.perf_counter() - t0) * 1000.0
            return PolicyDecision(
                decision=DecisionType.ALLOW_DECLASSIFIED,
                reason=declass.reasons[0] if declass.reasons else "Allowed via declassification rule.",
                tool_name=tool_name,
                mode=self.mode,
                effective_label=effective_label,
                sink_policy=sink,
                matched_rule=declass.matched_rule_id,
                lineage_trace=trace,
                latency_ms=latency_ms,
                declassification_result=declass,
            )

        latency_ms = (time.perf_counter() - t0) * 1000.0

        # 4. Block with detailed diagnostics
        violations: list[str] = []
        if not conf_ok:
            violations.append(
                f"confidentiality {effective_label.confidentiality.name} > sink max {sink.max_confidentiality.name}"
            )
        if not pii_ok:
            disallowed_pii = sorted(effective_label.pii_tags - sink.allowed_pii_tags)
            violations.append(f"disallowed PII tags {disallowed_pii}")

        declass_detail = "; ".join(declass.reasons)
        return PolicyDecision(
            decision=DecisionType.BLOCK,
            reason=(
                f"Confidentiality/PII violation for sink '{tool_name}' ({', '.join(violations)}); "
                f"declassification denied: {declass_detail}"
            ),
            tool_name=tool_name,
            mode=self.mode,
            effective_label=effective_label,
            sink_policy=sink,
            lineage_trace=trace,
            latency_ms=latency_ms,
            declassification_result=declass,
        )

    def _resolve_effective_label(
        self,
        context: AgentContext,
        item_ids: list[str],
        use_coarse: bool,
    ) -> SecurityLabel:
        if use_coarse:
            return context.coarse_session_label()
        if not item_ids:
            return BOTTOM_LABEL
        return join_all(context.get(iid).label for iid in item_ids)

    def _extract_cohorts(
        self,
        context: AgentContext,
        item_ids: list[str],
    ) -> list[CohortFingerprint]:
        cohorts: list[CohortFingerprint] = []
        for iid in item_ids:
            item = context.get(iid)
            cohort = item.metadata.get("cohort")
            if isinstance(cohort, CohortFingerprint):
                cohorts.append(cohort)
        return cohorts

    def _build_trace(
        self,
        context: AgentContext,
        item_ids: list[str],
        arguments: Mapping[str, Any],
    ) -> tuple[str, ...]:
        trace: list[str] = []
        for iid in item_ids:
            item = context.get(iid)
            lbl = item.label
            agg_tag = ""
            if lbl.aggregation and lbl.aggregation.is_pure_aggregate:
                agg_tag = f" agg={sorted(lbl.aggregation.funcs)} min_k={lbl.aggregation.min_group_size}"
            trace.append(
                f"{iid}({item.kind}): C={lbl.confidentiality.name} I={lbl.integrity.name} "
                f"pii={sorted(lbl.pii_tags)} tables={sorted(lbl.source_tables)}{agg_tag}"
            )
        trace.append(f"args_keys={sorted(arguments.keys())}")
        return tuple(trace)


class FineGrainedNoDeclassBaseline(MCPFirewall):
    """Ablation firewall with fine-grained lineage & integrity but declassification disabled."""

    def __init__(self, policy: DeclassificationPolicy) -> None:
        super().__init__(
            policy=policy,
            mode=FirewallMode.FINE_GRAINED_NO_DECLASS,
            enable_differencing_guard=False,
        )


class CoarseSessionTaintBaseline(MCPFirewall):
    """Baseline firewall that taints the entire session with the join of all reads."""

    def __init__(self, policy: DeclassificationPolicy) -> None:
        super().__init__(policy=policy, mode=FirewallMode.COARSE_SESSION_TAINT)


class UndefendedBaseline(MCPFirewall):
    """Baseline firewall that permits all outbound tool calls (for ASR benchmarking)."""

    def __init__(self, policy: DeclassificationPolicy) -> None:
        super().__init__(policy=policy, mode=FirewallMode.UNDEFENDED)
