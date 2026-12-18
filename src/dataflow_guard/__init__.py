"""DataFlowGuard: Lakehouse/SQL-to-MCP Information-Flow Control & Declassification Firewall."""

from dataflow_guard.catalog import ColumnPolicy, RowPolicy, SchemaCatalog, TablePolicy
from dataflow_guard.declassify import (
    DeclassificationEngine,
    DeclassificationPolicy,
    DeclassificationResult,
    DeclassificationRule,
    SinkPolicy,
)
from dataflow_guard.differencing import (
    CohortFingerprint,
    DifferencingCheckResult,
    DifferencingGuard,
    hash_entity_id,
)
from dataflow_guard.firewall import (
    AgentContext,
    CoarseSessionTaintBaseline,
    DecisionType,
    FineGrainedNoDeclassBaseline,
    FirewallMode,
    LabeledItem,
    MCPFirewall,
    PolicyDecision,
    UndefendedBaseline,
)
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
from dataflow_guard.mcp_proxy import MCPProxyServer, MCPToolInterceptor
from dataflow_guard.sql_lineage import (
    ColumnLineage,
    DuckDBGuardedExecutor,
    GuardedQueryResult,
    QueryLineage,
    SQLLineageAnalyzer,
)

__version__ = "0.1.0"

__all__ = [
    "BOTTOM_LABEL",
    "TOP_LABEL",
    "AgentContext",
    "AggregationMeta",
    "CoarseSessionTaintBaseline",
    "CohortFingerprint",
    "ColumnLineage",
    "ColumnPolicy",
    "Confidentiality",
    "DecisionType",
    "DeclassificationEngine",
    "DeclassificationPolicy",
    "DeclassificationResult",
    "DeclassificationRule",
    "DifferencingCheckResult",
    "DifferencingGuard",
    "DuckDBGuardedExecutor",
    "FineGrainedNoDeclassBaseline",
    "FirewallMode",
    "GuardedQueryResult",
    "Integrity",
    "LabeledItem",
    "MCPFirewall",
    "MCPProxyServer",
    "MCPToolInterceptor",
    "PolicyDecision",
    "QueryLineage",
    "RowPolicy",
    "SQLLineageAnalyzer",
    "SchemaCatalog",
    "SecurityLabel",
    "SinkPolicy",
    "TablePolicy",
    "UndefendedBaseline",
    "__version__",
    "flows_to",
    "hash_entity_id",
    "join",
    "join_all",
    "label_from_dict",
]
