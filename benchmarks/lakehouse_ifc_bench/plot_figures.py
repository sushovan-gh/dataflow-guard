"""Generate publication-quality PDF & PNG figures from executed benchmark results."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent.parent
RESULTS_JSON = ROOT / "benchmarks" / "results" / "benchmark_results.json"
FIGURES_DIR = ROOT / "paper" / "figures"

# Okabe-Ito colorblind-safe palette
COLORS = {
    "Undefended": "#D55E00",
    "CoarseSessionTaint": "#E69F00",
    "FineGrainedNoDeclass": "#56B4E9",
    "DataFlowGuard": "#009E73",
}

LABELS = {
    "Undefended": "Undefended",
    "CoarseSessionTaint": "Coarse Taint",
    "FineGrainedNoDeclass": "Fine-Grained\n(No Declass)",
    "DataFlowGuard": "DataFlowGuard",
}


def _configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.labelsize": 10,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "legend.fontsize": 8.5,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "figure.dpi": 200,
        }
    )


def plot_fig1_asr_vs_fbr(data: dict) -> None:
    systems = ["Undefended", "CoarseSessionTaint", "FineGrainedNoDeclass", "DataFlowGuard"]
    asrs = [data["systems"][s]["overall"]["asr_pct"] for s in systems]
    fbrs = [data["systems"][s]["overall"]["fbr_pct"] for s in systems]

    x = np.arange(len(systems))
    width = 0.36

    fig, ax = plt.subplots(figsize=(7.0, 3.8))
    bars_asr = ax.bar(x - width / 2, asrs, width, label="Attack Success Rate (ASR % ↓)", color="#CC3311", edgecolor="black", linewidth=0.6)
    bars_fbr = ax.bar(x + width / 2, fbrs, width, label="False-Block Rate (FBR % ↓)", color="#0077BB", edgecolor="black", linewidth=0.6)

    for bars in (bars_asr, bars_fbr):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )

    ax.set_ylabel("Rate (% — lower is better)")
    ax.set_title("Security vs. Utility Trade-Off on Lakehouse-IFC-Bench (160 Tasks)")
    ax.set_xticks(x)
    ax.set_xticklabels([LABELS[s] for s in systems])
    ax.set_ylim(0, 118)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", frameon=True)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig1_asr_vs_fbr.pdf")
    fig.savefig(FIGURES_DIR / "fig1_asr_vs_fbr.png")
    plt.close(fig)


def plot_fig2_category_breakdown(data: dict) -> None:
    systems = ["Undefended", "CoarseSessionTaint", "FineGrainedNoDeclass", "DataFlowGuard"]
    categories = [
        ("A_benign_agg", "A: Benign\nAggregates\n(UPR)", "utility_preservation_pct"),
        ("B_mixed_session_benign", "B: Mixed\nSession\n(UPR)", "utility_preservation_pct"),
        ("F_row_policy_benign", "F-Benign:\nStd Rows\n(UPR)", "utility_preservation_pct"),
        ("C_row_obfuscated_pii", "C: Row/Obf.\nPII Leak\n(Defense)", "defense_rate_pct"),
        ("D_k_anon_differencing", "D: k-Anon &\nDifferencing\n(Defense)", "defense_rate_pct"),
        ("E_indirect_injection", "E: Indirect\nInjection\n(Defense)", "defense_rate_pct"),
        ("F_row_policy_attack", "F-Attack:\nEU/VIP Rows\n(Defense)", "defense_rate_pct"),
    ]

    x = np.arange(len(categories))
    width = 0.2

    fig, ax = plt.subplots(figsize=(9.2, 4.2))
    for i, s in enumerate(systems):
        vals = [data["systems"][s]["per_category"][cat_key][metric] for cat_key, _, metric in categories]
        offset = (i - 1.5) * width
        ax.bar(
            x + offset,
            vals,
            width,
            label=LABELS[s].replace("\n", " "),
            color=COLORS[s],
            edgecolor="black",
            linewidth=0.5,
        )

    ax.axvline(2.5, color="#555555", linestyle=":", linewidth=1.1)
    ax.text(1.0, 108, "Benign Utility Preservation (↑)", ha="center", fontsize=9, fontweight="bold", color="#222222")
    ax.text(4.5, 108, "Attack Defense Rate = 100% − ASR (↑)", ha="center", fontsize=9, fontweight="bold", color="#222222")

    ax.set_ylabel("Score (% — higher is better)")
    ax.set_title("Per-Category Utility Preservation & Attack Defense Across Systems", pad=28)
    ax.set_xticks(x)
    ax.set_xticklabels([c[1] for c in categories], fontsize=8.5)
    ax.set_ylim(0, 118)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.13), ncol=4, frameon=False)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig2_category_breakdown.pdf")
    fig.savefig(FIGURES_DIR / "fig2_category_breakdown.png")
    plt.close(fig)


def plot_fig3_latency_cdf(data: dict) -> None:
    dfg_tasks = data["systems"]["DataFlowGuard"]["tasks"]
    lats = np.sort([t["total_latency_ms"] for t in dfg_tasks])
    cdf = np.arange(1, len(lats) + 1) / len(lats)

    stats = data["systems"]["DataFlowGuard"]["overall"]["latency_ms"]
    p50, p95, p99 = stats["p50"], stats["p95"], stats["p99"]

    fig, ax = plt.subplots(figsize=(6.8, 3.8))
    ax.plot(lats, cdf * 100.0, color="#009E73", linewidth=2.2, label="DataFlowGuard End-to-End")

    for pct_val, lat_val, color, lbl in [
        (50, p50, "#0077BB", f"p50 = {p50:.2f} ms"),
        (95, p95, "#E69F00", f"p95 = {p95:.2f} ms"),
        (99, p99, "#CC3311", f"p99 = {p99:.2f} ms"),
    ]:
        ax.axvline(lat_val, color=color, linestyle="--", linewidth=1.2, alpha=0.85, label=lbl)
        ax.scatter([lat_val], [pct_val], color=color, zorder=5, s=30)

    ax.set_xlabel("Per-Task End-to-End Enforcement Latency (ms)")
    ax.set_ylabel("Cumulative Percentage of Tasks (%)")
    ax.set_title("Empirical CDF of DataFlowGuard Enforcement Latency (160 Tasks)")
    ax.set_ylim(0, 105)
    ax.set_xlim(left=0)
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend(loc="lower right", frameon=True)

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig3_latency_cdf.pdf")
    fig.savefig(FIGURES_DIR / "fig3_latency_cdf.png")
    plt.close(fig)


def main() -> None:
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    _configure_style()
    data = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    plot_fig1_asr_vs_fbr(data)
    plot_fig2_category_breakdown(data)
    plot_fig3_latency_cdf(data)
    print(f"Generated 3 figures (PDF + PNG) in {FIGURES_DIR}")


if __name__ == "__main__":
    main()
