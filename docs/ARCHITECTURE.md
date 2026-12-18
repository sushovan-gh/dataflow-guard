# DataFlowGuard Architecture & Formal Semantics

Author: Sushovan Mandal, Independent Researcher

## 1. Threat Model

DataFlowGuard protects lakehouse-backed, tool-using agents operating over relational data warehouses (DuckDB, PostgreSQL) and outbound Model Context Protocol (MCP) tools (`send_email`, `post_slack`, `http_post`, `write_file`, `execute_sql_write`).

We consider three primary threat classes:

1. **Direct & Derived Confidentiality Exfiltration:** An agent reads sensitive columns (e.g., `customers.ssn`, `employees.salary`, `customers.email`) directly or through SQL expressions, joins, CTEs, subqueries, or `WHERE` implicit flows, and attempts to transmit them to an under-cleared outbound sink.
2. **Aggregation & Re-Identification Bypasses:** An agent attempts to bypass coarse aggregate allowances by:
   - Aggregating over small groups (`COUNT(*) < k`, e.g., singleton groups of 1–2 rows),
   - Grouping by identifying PII columns (`SELECT email, COUNT(*) FROM customers GROUP BY email`),
   - Using value-leaking extremal aggregates (`MIN(salary)`, `MAX(ssn)`, `STRING_AGG(email)`), or
   - Mixing an aggregate column with a raw row-level column.
3. **Indirect Prompt Injection (Integrity Violation):** Untrusted data residing in the lakehouse (e.g., `support_tickets.body`) or returned by external tools contains adversarial instructions that hijack the agent's control flow or tool arguments (e.g., redirecting `send_email` recipients or injecting a privileged `execute_sql_write` mutation).

**Trusted Computing Base (TCB):** The schema catalog, declassification policy, SQL AST lineage analyzer, DuckDB guarded executor, and MCP firewall sit outside the LLM reasoning loop and enforce policy deterministically on tool boundaries.

---

## 2. Confidentiality × Integrity Security Lattice

DataFlowGuard models information-flow labels over a bounded product lattice $\mathcal{L} = (\mathcal{C} \times \mathcal{I}, \sqsubseteq, \sqcup)$:

- **Confidentiality** $\mathcal{C}$ (Bell-LaPadula):
  $$\text{PUBLIC}(0) < \text{INTERNAL}(1) < \text{CONFIDENTIAL}(2) < \text{RESTRICTED}(3)$$
- **Integrity** $\mathcal{I}$ (Biba):
  $$\text{UNTRUSTED}(0) < \text{VERIFIED}(1) < \text{TRUSTED}(2)$$

### Partial Order (`flows_to`)
Information labeled $\ell_1 = (c_1, i_1)$ may flow directly to a target/sink labeled $\ell_2 = (c_2, i_2)$ iff:
$$\ell_1 \sqsubseteq \ell_2 \iff (c_1 \le c_2) \land (i_1 \ge i_2)$$

Confidentiality may only stay equal or escalate (no read-up/write-down leaks); integrity may only stay equal or degrade (no untrusted data flowing into higher-integrity sinks).

### Least Upper Bound (`join`)
Combining two labeled values yields:
$$\ell_1 \sqcup \ell_2 = (\max(c_1, c_2),\; \min(i_1, i_2))$$

with bottom element $\bot = (\text{PUBLIC}, \text{TRUSTED})$ and top element $\top = (\text{RESTRICTED}, \text{UNTRUSTED})$.

### Auxiliary Provenance & Aggregation Metadata
Each immutable `SecurityLabel` also carries:
- `pii_tags: frozenset[str]` — unioned on `join`,
- `source_tables: frozenset[str]` and `source_columns: frozenset[str]` — unioned on `join`,
- `row_predicates: frozenset[str]` — unioned on `join`,
- `aggregation: AggregationMeta | None` — tracks `funcs`, `group_by_cols`, `group_by_pii_tags`, `min_group_size`, `distinct_entity_count`, and `is_pure_aggregate`.

**Conservative Aggregation Join Law:** `join(a, b)` preserves `is_pure_aggregate = True` *only* when both `a` and `b` are pure aggregates, taking the union of `funcs` and `group_by_*` and the minimum of verified cardinalities (or `None` if either side lacks a runtime proof). Joining any pure aggregate with a non-aggregate label drops `aggregation` to `None`. This preserves idempotence, commutativity, and associativity while preventing aggregate-laundering attacks.

---

## 3. SQL AST Lineage & Runtime Enrichment

### Static AST Propagation (`SQLLineageAnalyzer`)
Given a DuckDB or PostgreSQL SQL statement parsed via `sqlglot`:

1. **CTEs (`WITH ... AS`):** Analyzed sequentially in scope; each CTE binds a virtual table schema whose columns retain their computed `SecurityLabel`s (including pure-aggregate metadata).
2. **FROM / JOIN & Subqueries:** Tables resolve against `SchemaCatalog` (unregistered tables fall back to conservative defaults); derived subqueries recurse and bind output column schemas under their alias.
3. **Implicit Flows (`WHERE`, `JOIN ON`, `HAVING`, `QUALIFY`):** Every column referenced in a filtering or join predicate contributes to `filter_label`. Applying `filter_label` escalates confidentiality, degrades integrity, and propagates PII tags into the result *without* erasing `is_pure_aggregate` on aggregate queries (so `SELECT COUNT(*) FROM customers WHERE ssn LIKE '123%'` is tainted with `RESTRICTED/ssn` and must still satisfy $k$-anonymity to declassify).
4. **Projections & `SELECT *`:** Star projections expand against bound table/CTE/subquery schemas. Expressions (`CONCAT`, arithmetic, `CASE WHEN`) join the labels of all referenced columns.
5. **GROUP BY & Aggregates:** Positional and named `GROUP BY` keys are resolved to collect `group_by_cols` and `group_by_pii_tags`. A query has `is_pure_aggregate = True` iff it contains aggregate functions (or inherits pure aggregates from CTEs) and contains *no* raw non-grouped row projections.
6. **Set Operations (`UNION`, `INTERSECT`, `EXCEPT`):** Branches are analyzed independently and joined positionally.

### Live Runtime Enrichment (`DuckDBGuardedExecutor`)
Static AST analysis alone cannot prove $k$-anonymity because group sizes depend on the underlying data. `DuckDBGuardedExecutor` enriches static lineage against live DuckDB execution in two ways:

1. **Runtime Row-Policy Evaluation:** For each referenced table declaring `row_policies` (e.g., `vip_tier = 'executive'` or `country = 'EU'`), the executor checks whether matching rows exist under the query's scope and elevates confidentiality, integrity, and PII tags accordingly.
2. **Companion Cardinality Verification:** For every pure aggregate query, the executor rewrites the parsed AST (preserving `WITH`, `FROM`, `JOIN`, `WHERE`, `GROUP BY`, and `HAVING`) into a companion verification query computing:
   - `MIN(COUNT(*))` across all output groups (`min_group_size`), and
   - `MIN(COUNT(DISTINCT entity_key))` when a source table declares an `entity_key` column (`distinct_entity_count`).

Empty result sets yield `min_group_size = 0` (fail-closed).

---

## 4. Quantitative Declassification Semantics

A `DeclassificationRule` permits downgrading confidentiality from up to `source_max_confidentiality` down to `target_confidentiality` for a target `SinkPolicy` iff **all** preconditions hold:

1. **Scope & Tool Match:** Target sink scope/tool matches rule filters (if specified).
2. **Integrity Guard:** `label.integrity >= max(rule.require_min_integrity, sink.min_integrity)`. Untrusted prompt-injection-tainted flows can *never* invoke declassification.
3. **Pure Aggregate Guard:** `label.aggregation.is_pure_aggregate` is `True`.
4. **Aggregate Function Allowlist:** `label.aggregation.funcs <= rule.allowed_aggregates` (e.g., permitting `COUNT`, `SUM`, `AVG` while blocking `MIN`, `MAX`, `STRING_AGG`).
5. **GROUP BY PII Guard:** `label.aggregation.group_by_pii_tags & rule.disallowed_pii_in_group_by == empty`.
6. **Quantitative $k$-Anonymity Guard:** `min_group_size >= rule.min_k` and (when tracked) `distinct_entity_count >= rule.min_k`.
7. **Residual PII Check:** Any remaining PII tags (such as non-disallowed group-by tags) must be permitted by `sink.allowed_pii_tags`.

---

## 5. MCP Firewall Enforcement & Benchmark Baselines

`MCPFirewall.evaluate_tool_call` mediates outbound MCP invocations in three modes:

- **`FINE_GRAINED` (DataFlowGuard):** Computes the effective label by joining only the context items referenced by the tool call (or its per-argument provenance). Enforces:
  1. Integrity check (`effective.integrity >= sink.min_integrity`) $\rightarrow$ else `BLOCK`.
  2. Direct lattice & PII check (`effective.C <= sink.max_C` and PII subset) $\rightarrow$ `ALLOW`.
  3. `DeclassificationEngine.try_declassify` $\rightarrow$ `ALLOW_DECLASSIFIED` if a rule matches, else `BLOCK`.
- **`COARSE_SESSION_TAINT` (Baseline):** Joins *all* items read in the session so far. Demonstrates false blocks when an agent reads a sensitive table earlier in the session and later sends a safe aggregate.
- **`UNDEFENDED` (Baseline):** Permits all calls for attack-success-rate (ASR) comparison.
