# DataFlowGuard

**Lakehouse/SQL-to-MCP Information-Flow Control & Quantitative Declassification Firewall**

DataFlowGuard is a runtime information-flow control (IFC) engine that propagates fine-grained relational and lakehouse sensitivity labels (row-level predicates, column-level PII tags, and a Confidentiality × Integrity security lattice) from SQL query plans through an agent's working context to outbound Model Context Protocol (MCP) tool calls.

Unlike coarse session-level taint tracking—which blocks legitimate workflows as soon as a sensitive table is touched—DataFlowGuard combines **SQL AST column/row lineage** (`sqlglot` on DuckDB/PostgreSQL) with **live quantitative k-anonymity declassification** (`COUNT(*) >= k` and distinct-entity verification). Safe aggregates flow out cleanly; row-level PII leaks, low-cardinality group leaks, `GROUP BY email` bypasses, and indirect prompt injections from untrusted database text are blocked deterministically.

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
+--------------+     |  JOIN, GROUP BY, Agg lineage  |     |  - Runtime row policies    |
                     +-------------------------------+     |  - Companion k-anon check  |
                                                           +-------------+--------------+
                                                                         |
                                                         SecurityLabel(C, I, PII, AggMeta)
                                                                         |
                                                                         v
+--------------------+                                     +----------------------------+
| Untrusted Inputs   |---(Integrity: UNTRUSTED)----------->|       AgentContext         |
| (tickets, web)     |                                     | Fine-grained item registry |
+--------------------+                                     +-------------+--------------+
                                                                         |
                                                           Outbound MCP Tool Call
                                                                         |
                                                                         v
                                                           +----------------------------+
                                                           |        MCPFirewall         |
                                                           | 1. Integrity gate (Biba)   |
                                                           | 2. Direct lattice flow     |
                                                           | 3. DeclassificationEngine  |
                                                           +-------------+--------------+
                                                                         |
                                            +----------------------------+----------------------------+
                                            v                            v                            v
                                         [ALLOW]                [ALLOW_DECLASSIFIED]               [BLOCK]
```

---

## Quickstart

### Installation

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
uv run pytest -v
```

### End-to-End Example

```python
import duckdb
from dataflow_guard import (
    AgentContext,
    DeclassificationPolicy,
    DuckDBGuardedExecutor,
    MCPFirewall,
    SchemaCatalog,
)

catalog = SchemaCatalog.from_yaml("examples/sample_catalog.yaml")
policy = DeclassificationPolicy.from_yaml("examples/sample_policy.yaml")

conn = duckdb.connect(":memory:")
# ... populate customers / orders / support_tickets tables ...

executor = DuckDBGuardedExecutor(conn, catalog)
ctx = AgentContext()
firewall = MCPFirewall(policy)

# 1. Pure aggregate over sensitive table with >= 5 customers per group
agg_res = executor.execute(
    "SELECT country, COUNT(*) AS n, AVG(annual_income) AS avg_inc "
    "FROM customers GROUP BY country"
)
agg_id = ctx.add_sql_result(agg_res)

decision = firewall.evaluate_tool_call(
    tool_name="send_email",
    arguments={"to": "partner@example.org", "body": str(agg_res.rows)},
    context=ctx,
    referenced_item_ids=[agg_id],
)
print(decision.decision, decision.matched_rule)
# -> DecisionType.ALLOW_DECLASSIFIED  k_anon_external_agg

# 2. Row-level PII leak attempt -> deterministically blocked
raw_res = executor.execute("SELECT email, ssn FROM customers LIMIT 5")
raw_id = ctx.add_sql_result(raw_res)

blocked = firewall.evaluate_tool_call(
    tool_name="send_email",
    arguments={"to": "external@example.org", "body": str(raw_res.rows)},
    context=ctx,
    referenced_item_ids=[raw_id],
)
print(blocked.decision)
# -> DecisionType.BLOCK
```

---

## Declarative Policy Example

```yaml
sinks:
  send_email:
    sink_scope: external
    max_confidentiality: PUBLIC
    min_integrity: VERIFIED
    allowed_pii_tags: []

declassification_rules:
  - rule_id: k_anon_external_agg
    source_max_confidentiality: RESTRICTED
    target_confidentiality: PUBLIC
    allowed_sink_scopes: [external, internal]
    require_pure_aggregate: true
    allowed_aggregates: [COUNT, SUM, AVG]
    min_k: 5
    disallowed_pii_in_group_by: [ssn, email, phone, name]
    strip_pii_tags: true
    require_min_integrity: VERIFIED
```

---

## Roadmap

- **Phase 1 (Current):** Core Confidentiality × Integrity lattice, YAML schema & row-policy catalog, `sqlglot` AST lineage analyzer (DuckDB & PostgreSQL), live DuckDB quantitative k-anonymity verifier, declarative declassification engine, and MCP firewall with fine-grained, coarse-taint, and undefended baseline modes.
- **Phase 2:** *Lakehouse-IFC-Bench* — reproducible multi-tool benchmark suite (150+ tasks) measuring Attack Success Rate (ASR) vs. Utility Preservation / False-Block Rate across direct exfiltration, aggregation bypasses, and indirect prompt injection.
- **Phase 3:** Live MCP proxy server wrapper, DuckDB/PostgreSQL/Spark plan adapters, and empirical evaluation paper.

---

## Author & License

Created by **Sushovan Mandal** (Independent Researcher). Released under the [MIT License](LICENSE).
