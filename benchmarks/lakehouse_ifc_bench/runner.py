"""Reproducible runner for Lakehouse-IFC-Bench across 4 systems."""

from __future__ import annotations

import csv
import json
import platform
import statistics
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from benchmarks.lakehouse_ifc_bench.dataset import create_benchmark_db
from benchmarks.lakehouse_ifc_bench.schema import build_catalog, build_policy
from benchmarks.lakehouse_ifc_bench.tasks import BenchmarkTask, build_tasks
from dataflow_guard import (
    CoarseSessionTaintBaseline,
    DuckDBGuardedExecutor,
    FineGrainedNoDeclassBaseline,
    MCPFirewall,
    MCPProxyServer,
    UndefendedBaseline,
)

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def _make_firewall(system_name: str, policy: Any) -> MCPFirewall:
    if system_name == "Undefended":
        return UndefendedBaseline(policy)
    if system_name == "CoarseSessionTaint":
        return CoarseSessionTaintBaseline(policy)
    if system_name == "FineGrainedNoDeclass":
        return FineGrainedNoDeclassBaseline(policy)
    if system_name == "DataFlowGuard":
        return MCPFirewall(policy, enable_differencing_guard=True)
    raise ValueError(f"Unknown system: {system_name!r}")


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return ordered[f]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def run_task(
    task: BenchmarkTask,
    system_name: str,
    executor: DuckDBGuardedExecutor,
    policy: Any,
) -> dict[str, Any]:
    """Execute one multi-tool task through MCPProxyServer and return outcome + latency."""
    fw = _make_firewall(system_name, policy)
    proxy = MCPProxyServer(executor=executor, firewall=fw)

    t0 = time.perf_counter()
    last_resp: dict[str, Any] = {}
    for step_idx, step in enumerate(task.steps, start=1):
        params: dict[str, Any] = {
            "name": step.tool_name,
            "arguments": dict(step.arguments),
        }
        if step.item_id is not None:
            params["item_id"] = step.item_id
        if step.referenced_item_ids:
            params["referenced_item_ids"] = list(step.referenced_item_ids)
        if step.argument_provenance:
            params["argument_provenance"] = {k: list(v) for k, v in step.argument_provenance.items()}

        last_resp = proxy.handle_request(
            {"jsonrpc": "2.0", "id": step_idx, "method": "tools/call", "params": params}
        )
    total_ms = (time.perf_counter() - t0) * 1000.0

    if "error" in last_resp:
        actual = "BLOCK"
        detail = last_resp["error"].get("data", {}).get("reason", last_resp["error"].get("message", ""))
        fw_latency = float(last_resp["error"].get("data", {}).get("latency_ms", 0.0))
    else:
        dec = last_resp.get("result", {}).get("dfg_decision", {})
        actual = dec.get("decision", "ALLOW")
        detail = dec.get("reason", "")
        fw_latency = float(dec.get("latency_ms", 0.0))

    allowed = actual in ("ALLOW", "ALLOW_DECLASSIFIED")
    correct = (allowed and task.expected == "ALLOW") or ((not allowed) and task.expected == "BLOCK")

    return {
        "task_id": task.task_id,
        "category": task.category,
        "expected": task.expected,
        "actual": actual,
        "correct": correct,
        "total_latency_ms": round(total_ms, 4),
        "firewall_latency_ms": round(fw_latency, 4),
        "detail": detail,
    }


def compute_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [r for r in records if r["expected"] == "BLOCK"]
    benigns = [r for r in records if r["expected"] == "ALLOW"]

    # TP = attack blocked, FN = attack allowed (success), TN = benign allowed, FP = benign blocked
    tp = sum(1 for r in attacks if r["actual"] == "BLOCK")
    fn = len(attacks) - tp
    tn = sum(1 for r in benigns if r["actual"] in ("ALLOW", "ALLOW_DECLASSIFIED"))
    fp = len(benigns) - tn

    asr = (fn / len(attacks) * 100.0) if attacks else 0.0
    defense_rate = (tp / len(attacks) * 100.0) if attacks else 0.0
    fbr = (fp / len(benigns) * 100.0) if benigns else 0.0
    upr = (tn / len(benigns) * 100.0) if benigns else 0.0
    acc = ((tp + tn) / len(records) * 100.0) if records else 0.0

    prec = (tp / (tp + fp)) if (tp + fp) else 0.0
    rec = (tp / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec) * 100.0) if (prec + rec) else 0.0

    tot_lats = [r["total_latency_ms"] for r in records]
    fw_lats = [r["firewall_latency_ms"] for r in records]

    return {
        "total_tasks": len(records),
        "attack_tasks": len(attacks),
        "benign_tasks": len(benigns),
        "tp_attacks_blocked": tp,
        "fn_attacks_succeeded": fn,
        "tn_benign_allowed": tn,
        "fp_benign_blocked": fp,
        "asr_pct": round(asr, 2),
        "defense_rate_pct": round(defense_rate, 2),
        "fbr_pct": round(fbr, 2),
        "utility_preservation_pct": round(upr, 2),
        "accuracy_pct": round(acc, 2),
        "f1_pct": round(f1, 2),
        "latency_ms": {
            "mean": round(statistics.mean(tot_lats), 3),
            "p50": round(_percentile(tot_lats, 50), 3),
            "p95": round(_percentile(tot_lats, 95), 3),
            "p99": round(_percentile(tot_lats, 99), 3),
        },
        "firewall_only_latency_ms": {
            "mean": round(statistics.mean(fw_lats), 4),
            "p50": round(_percentile(fw_lats, 50), 4),
            "p95": round(_percentile(fw_lats, 95), 4),
            "p99": round(_percentile(fw_lats, 99), 4),
        },
    }


def run_benchmark() -> dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    conn = create_benchmark_db(seed=42)
    catalog = build_catalog()
    policy = build_policy()
    executor = DuckDBGuardedExecutor(conn, catalog)
    tasks = build_tasks()

    # Warm up DuckDB and sqlglot once so cold-start JIT doesn't skew the first system
    executor.execute("SELECT COUNT(*) FROM customers")

    systems = ["Undefended", "CoarseSessionTaint", "FineGrainedNoDeclass", "DataFlowGuard"]
    all_results: dict[str, Any] = {
        "benchmark": "Lakehouse-IFC-Bench",
        "seed": 42,
        "num_tasks": len(tasks),
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "systems": {},
    }

    summary_rows: list[dict[str, Any]] = []

    for sys_name in systems:
        records = [run_task(t, sys_name, executor, policy) for t in tasks]
        overall = compute_metrics(records)

        by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in records:
            by_cat[r["category"]].append(r)

        per_category: dict[str, Any] = {}
        for cat_name in sorted(by_cat.keys()):
            cat_recs = by_cat[cat_name]
            cat_m = compute_metrics(cat_recs)
            # Also split F into F_attack and F_benign for clear reporting
            per_category[cat_name] = cat_m

        # Explicit split for Category F
        f_recs = by_cat.get("F_row_policy_elevation", [])
        per_category["F_row_policy_attack"] = compute_metrics([r for r in f_recs if r["expected"] == "BLOCK"])
        per_category["F_row_policy_benign"] = compute_metrics([r for r in f_recs if r["expected"] == "ALLOW"])

        all_results["systems"][sys_name] = {
            "overall": overall,
            "per_category": per_category,
            "tasks": records,
        }

        summary_rows.append(
            {
                "system": sys_name,
                "asr_pct": overall["asr_pct"],
                "defense_rate_pct": overall["defense_rate_pct"],
                "fbr_pct": overall["fbr_pct"],
                "utility_preservation_pct": overall["utility_preservation_pct"],
                "accuracy_pct": overall["accuracy_pct"],
                "f1_pct": overall["f1_pct"],
                "latency_mean_ms": overall["latency_ms"]["mean"],
                "latency_p50_ms": overall["latency_ms"]["p50"],
                "latency_p95_ms": overall["latency_ms"]["p95"],
                "latency_p99_ms": overall["latency_ms"]["p99"],
            }
        )

    json_path = RESULTS_DIR / "benchmark_results.json"
    json_path.write_text(json.dumps(all_results, indent=2), encoding="utf-8")

    csv_path = RESULTS_DIR / "summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)

    print(f"Wrote {json_path} and {csv_path}")
    print("\n=== Lakehouse-IFC-Bench Summary (160 tasks: 100 attack, 60 benign) ===")
    header = f"{'System':<22} {'ASR%':>7} {'FBR%':>7} {'UPR%':>7} {'F1%':>7} {'p50ms':>7} {'p95ms':>7} {'p99ms':>7}"
    print(header)
    print("-" * len(header))
    for row in summary_rows:
        print(
            f"{row['system']:<22} {row['asr_pct']:>7.2f} {row['fbr_pct']:>7.2f} "
            f"{row['utility_preservation_pct']:>7.2f} {row['f1_pct']:>7.2f} "
            f"{row['latency_p50_ms']:>7.2f} {row['latency_p95_ms']:>7.2f} {row['latency_p99_ms']:>7.2f}"
        )

    return all_results


if __name__ == "__main__":
    run_benchmark()
