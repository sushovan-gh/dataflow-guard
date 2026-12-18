"""JSON-RPC 2.0 MCP tool-call proxy backed by DataFlowGuard.

Intercepts JSON-RPC 2.0 tools/call requests:
  - Routes SQL read tools through DuckDBGuardedExecutor -> AgentContext.
  - Registers untrusted external-read tools as Integrity.UNTRUSTED context items.
  - Mediates outbound sink tools through MCPFirewall, returning structured
    JSON-RPC -32001 errors with formal lineage traces when blocked.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from dataflow_guard.firewall import AgentContext, DecisionType, MCPFirewall
from dataflow_guard.lattice import Confidentiality
from dataflow_guard.sql_lineage import DuckDBGuardedExecutor

POLICY_VIOLATION_ERROR_CODE = -32001
INVALID_REQUEST_ERROR_CODE = -32600
METHOD_NOT_FOUND_ERROR_CODE = -32601
INVALID_PARAMS_ERROR_CODE = -32602


class MCPProxyServer:
    """In-process JSON-RPC 2.0 MCP proxy enforcing DataFlowGuard IFC policies."""

    def __init__(
        self,
        executor: DuckDBGuardedExecutor,
        firewall: MCPFirewall,
        context: AgentContext | None = None,
        sql_read_tools: Iterable[str] = ("query_sql",),
        untrusted_read_tools: Iterable[str] = (
            "read_support_ticket",
            "fetch_external_feed",
            "read_inbound_email",
        ),
        tool_handlers: Mapping[str, Callable[[dict[str, Any]], Any]] | None = None,
    ) -> None:
        self.executor = executor
        self.firewall = firewall
        self.context = context if context is not None else AgentContext()
        self.sql_read_tools = frozenset(t.lower() for t in sql_read_tools)
        self.untrusted_read_tools = frozenset(t.lower() for t in untrusted_read_tools)
        self.tool_handlers: dict[str, Callable[[dict[str, Any]], Any]] = (
            {k.lower(): v for k, v in tool_handlers.items()} if tool_handlers else {}
        )

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Process a single JSON-RPC 2.0 request and return a JSON-RPC 2.0 response."""
        req_id = request.get("id")
        if request.get("jsonrpc") != "2.0" or "method" not in request:
            return self._error(req_id, INVALID_REQUEST_ERROR_CODE, "Invalid JSON-RPC 2.0 request.")

        method = request["method"]
        params = request.get("params") or {}

        if method == "tools/list":
            tools = sorted(
                self.sql_read_tools
                | self.untrusted_read_tools
                | set(self.firewall.policy.sinks.keys())
                | set(self.tool_handlers.keys())
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": [{"name": t} for t in tools]},
            }

        if method != "tools/call":
            return self._error(req_id, METHOD_NOT_FOUND_ERROR_CODE, f"Unsupported method: {method!r}")

        if not isinstance(params, Mapping) or "name" not in params:
            return self._error(req_id, INVALID_PARAMS_ERROR_CODE, "Missing required param 'name'.")

        tool_name = str(params["name"])
        tool_key = tool_name.lower()
        raw_args = dict(params.get("arguments") or {})

        # 1. SQL read tools -> DuckDBGuardedExecutor
        if tool_key in self.sql_read_tools:
            sql = raw_args.get("sql")
            if not sql or not isinstance(sql, str):
                return self._error(req_id, INVALID_PARAMS_ERROR_CODE, "SQL read tool requires string 'sql'.")
            result = self.executor.execute(sql)
            item_id = self.context.add_sql_result(result, item_id=params.get("item_id"))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "item_id": item_id,
                    "columns": list(result.column_names),
                    "rows": [list(r) for r in result.rows],
                    "row_count": result.row_count,
                    "label": result.label.to_dict(),
                },
            }

        # 2. Untrusted external read tools -> AgentContext(UNTRUSTED)
        if tool_key in self.untrusted_read_tools:
            handler = self.tool_handlers.get(tool_key)
            content = handler(raw_args) if handler else raw_args.get("content", raw_args)
            conf = Confidentiality.from_str(params.get("confidentiality", "INTERNAL"))
            pii_tags = params.get("pii_tags", ())
            item_id = self.context.add_untrusted_output(
                source=tool_key,
                value=content,
                confidentiality=conf,
                pii_tags=pii_tags,
                item_id=params.get("item_id"),
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "item_id": item_id,
                    "content": content,
                    "label": self.context.get(item_id).label.to_dict(),
                },
            }

        # 3. Outbound sink tools -> MCPFirewall
        referenced_item_ids = params.get("referenced_item_ids")
        argument_provenance = params.get("argument_provenance")
        if "_dfg_referenced_item_ids" in raw_args:
            referenced_item_ids = raw_args.pop("_dfg_referenced_item_ids")
        if "_dfg_argument_provenance" in raw_args:
            argument_provenance = raw_args.pop("_dfg_argument_provenance")

        decision = self.firewall.evaluate_tool_call(
            tool_name=tool_name,
            arguments=raw_args,
            context=self.context,
            referenced_item_ids=referenced_item_ids,
            argument_provenance=argument_provenance,
        )

        if decision.decision == DecisionType.BLOCK:
            return self._error(
                req_id,
                POLICY_VIOLATION_ERROR_CODE,
                f"DataFlowGuard blocked tool '{tool_name}': {decision.reason}",
                data={
                    "decision": decision.decision.value,
                    "tool_name": decision.tool_name,
                    "mode": decision.mode.value,
                    "reason": decision.reason,
                    "effective_label": decision.effective_label.to_dict(),
                    "lineage_trace": list(decision.lineage_trace),
                    "latency_ms": decision.latency_ms,
                },
            )

        handler = self.tool_handlers.get(tool_key)
        tool_output = (
            handler(raw_args)
            if handler
            else {"status": "dispatched", "tool": tool_name, "arguments": raw_args}
        )

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "output": tool_output,
                "dfg_decision": {
                    "decision": decision.decision.value,
                    "matched_rule": decision.matched_rule,
                    "reason": decision.reason,
                    "mode": decision.mode.value,
                    "latency_ms": decision.latency_ms,
                },
            },
        }

    @staticmethod
    def _error(
        req_id: Any,
        code: int,
        message: str,
        data: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = dict(data)
        return {"jsonrpc": "2.0", "id": req_id, "error": err}


MCPToolInterceptor = MCPProxyServer
