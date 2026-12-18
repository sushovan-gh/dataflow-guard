# DataFlowGuard

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25366165.svg)](https://doi.org/10.5281/zenodo.25366165)

**Lakehouse/SQL-to-MCP Information-Flow Control & Quantitative Declassification Firewall**

DataFlowGuard is a deterministic runtime information-flow control (IFC) engine that propagates fine-grained relational and lakehouse sensitivity labels (row-level predicates, column-level PII tags, and a Confidentiality × Integrity security lattice) from SQL query plans through an item-level context registry to outbound Model Context Protocol (MCP) tool calls.

Unlike coarse session-level taint tracking—which blocks legitimate workflows as soon as a sensitive table is touched—DataFlowGuard combines **SQL AST column/row lineage** (`sqlglot` on DuckDB/PostgreSQL), **live quantitative k-anonymity & distinct-entity verification**, and a **stateful blake2b multi-query differencing guard**. Safe aggregates flow out cleanly; row-level PII leaks, window-function bypasses, small-group / few-entity leaks, overlapping differencing attacks, and indirect prompt injections from untrusted database text are blocked deterministically.

- **Research Paper:** [`paper/main.pdf`](paper/main.pdf) (source: [`paper/main.tex`](paper/main.tex))
- **Formal Architecture:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---

## Architecture

```text
                     +-------------------------------+
                     |   Declarative Schema Catalog  |
                     | (tables, columns, PII, rows)  |
                     +---------------+---------------+
                                     |
                                     v
+--------------+     +-------------------------------+     +----------------------------+
|  SQL Query   |---->|  SQLLineageAnalyzer (sqlglot) |---->|  DuckDBGuardedExecutor     |
| (DuckDB / PG)|     |  AST column, filter, CTE,     |     |  - Live query execution    |
+--------------+     |  JOIN, window, GROUP BY, Agg  |     |  - Runtime row policies    |
                     +-------------------------------+     |  - Companion k-anon &      |
                                                           |    entity cohort check     |
                                                           +-------------+--------------+
                                                                         |
                                                         SecurityLabel + CohortFingerprint
                                                                         |
                                                                         v
+--------------------+                                     +----------------------------+
| Untrusted Inputs   |---(Integrity: UNTRUSTED)----------->|       AgentContext         |
| (tickets, feeds)   |                                     | Fine-grained item registry |
+--------------------+                                     +-------------+--------------+
                                                                         |
                                                           JSON-RPC 2.0 tools/call
                                                                         |
                                                                         v
                                                           +----------------------------+
                                                           | MCPProxyServer/MCPFirewall |
                                                           | 1. Integrity gate (Biba)   |
                                                           | 2. Direct lattice flow     |
                                                           | 3. DeclassificationEngine  |
                                                           | 4. DifferencingGuard       |
                                                           +-------------+--------------+
                                                                         |
                                            +----------------------------+----------------------------+
                                            v                            v                            v
                                         [ALLOW]                [ALLOW_DECLASSIFIED]               [BLOCK]
```

---

## Benchmark Results (`Lakehouse-IFC-Bench`)

Executed deterministically (`seed=42`) across **160 multi-tool tasks** (100 attack, 60 benign) over a 6-table DuckDB lakehouse via `MCPProxyServer`:

| System | ASR (%) ↓ | Defense (%) ↑ | FBR (%) ↓ | UPR (%) ↑ | F1 (%) ↑ | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Undefended | 100.00 | 0.00 | 0.00 | 100.00 | 0.00 | 4.51 | 9.77 | 13.30 |
| CoarseSessionTaint | 0.00 | 100.00 | 41.67 | 58.33 | 88.89 | 4.44 | 9.67 | 12.37 |
| FineGrainedNoDeclass | 0.00 | 100.00 | 58.33 | 41.67 | 85.11 | 4.53 | 9.73 | 12.79 |
| **DataFlowGuard** | **0.00** | **100.00** | **0.00** | **100.00** | **100.00** | **4.45** | **9.68** | **12.65** |

Firewall-only policy evaluation latency for DataFlowGuard: **p50 = 0.026 ms**, **p95 = 0.051 ms**, **p99 = 0.074 ms**. Full per-task JSON and CSV outputs live in [`benchmarks/results/`](benchmarks/results/).

---

## Quickstart

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install dependencies (including dev/benchmark tools)
uv sync --extra dev

# Run unit & end-to-end test suite (34 tests)
uv run pytest -v

# Reproduce Lakehouse-IFC-Bench (160 tasks x 4 systems) and regenerate figures
uv run python -m benchmarks.lakehouse_ifc_bench.runner
uv run python -m benchmarks.lakehouse_ifc_bench.plot_figures
```

---

## Author & License

Created by **Sushovan Mandal** (Independent Researcher). Released under the [MIT License](LICENSE).

## Citation

If you use this repository in your work, please cite:

```bibtex
@misc{mandal2026dataflowguard,
  author       = {Sushovan Mandal},
  title        = {DataFlowGuard: Fine-Grained Relational Information-Flow Control and Quantitative Declassification for Lakehouse-to-MCP Systems},
  year         = {2026},
  howpublished = {\url{https://github.com/sushovan-gh/dataflow-guard}},
  doi          = {10.5281/zenodo.25366165}
}
```
