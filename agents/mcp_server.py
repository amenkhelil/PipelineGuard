"""Minimal stdio MCP (Model Context Protocol) server for PipelineGuard."""

import json
import sys
from typing import Any, Dict, List, Optional

from agents.context import load_dotenv
from agents.orchestrator import TriageOrchestrator
from agents.schema import TriageRequest
from agents.tools import query_findings

PROTOCOL_VERSION = "2024-11-05"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "list_pending_triages",
        "description": "List PipelineGuard triage diagnoses currently awaiting human approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "get_triage",
        "description": "Retrieve full triage details, including proposed patch and provider, by ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"triage_id": {"type": "string"}},
            "required": ["triage_id"],
        },
    },
    {
        "name": "decide_triage",
        "description": "Approve or reject a pending PipelineGuard triage recommendation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "triage_id": {"type": "string"},
                "decision": {"type": "string", "enum": ["approve", "reject"]},
            },
            "required": ["triage_id", "decision"],
        },
    },
    {
        "name": "query_security_findings",
        "description": "Query normalized, secret-redacted findings from a findings SQLite database.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string"},
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                },
            },
            "required": ["db_path"],
        },
    },
    {
        "name": "triage_failure",
        "description": "Run PipelineGuard specialist triage on CI, security, or deployment context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "enum": ["ci", "security", "deployment"]},
                "context": {"type": "object"},
                "run_id": {"type": "string"},
            },
            "required": ["category", "context"],
        },
    },
]


def _text_result(payload: Any, is_error: bool = False) -> Dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    result: Dict[str, Any] = {"content": [{"type": "text", "text": text}]}
    if is_error:
        result["isError"] = True
    return result


class MCPServer:
    """Handles MCP JSON-RPC 2.0 requests over newline-delimited JSON."""

    def __init__(self, orchestrator: Optional[TriageOrchestrator] = None):
        self._orchestrator = orchestrator

    @property
    def orchestrator(self) -> TriageOrchestrator:
        if self._orchestrator is None:
            self._orchestrator = TriageOrchestrator()
        return self._orchestrator

    def handle_message(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = request.get("method", "")
        msg_id = request.get("id")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None

        if msg_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "pipelineguard", "version": "1.0.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                tool_result = self._call_tool(name, args)
            except Exception as exc:
                tool_result = _text_result(str(exc), is_error=True)
            return {"jsonrpc": "2.0", "id": msg_id, "result": tool_result}

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _call_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "list_pending_triages":
            limit = max(1, min(int(args.get("limit", 50)), 200))
            pending = [r.to_dict() for r in self.orchestrator.list_pending()[:limit]]
            return _text_result({"count": len(pending), "pending": pending})

        if name == "get_triage":
            triage_id = str(args.get("triage_id", "")).strip()
            item = self.orchestrator.get(triage_id)
            if not item:
                return _text_result(f"Triage record '{triage_id}' not found", is_error=True)
            return _text_result(item.to_dict())

        if name == "decide_triage":
            triage_id = str(args.get("triage_id", "")).strip()
            decision = str(args.get("decision", "")).strip().lower()
            if decision == "approve":
                item = self.orchestrator.approve(triage_id, actor="mcp-client")
            elif decision == "reject":
                item = self.orchestrator.reject(triage_id, actor="mcp-client")
            else:
                return _text_result("decision must be 'approve' or 'reject'", is_error=True)
            if not item:
                return _text_result(f"Unable to {decision} triage '{triage_id}'", is_error=True)
            return _text_result(item.to_dict())

        if name == "query_security_findings":
            db_path = str(args.get("db_path", "")).strip()
            min_severity = str(args.get("min_severity", "")).strip()
            findings = query_findings(db_path, min_severity=min_severity)
            return _text_result({"count": len(findings), "findings": findings})

        if name == "triage_failure":
            req = TriageRequest(
                category=str(args.get("category", "")),
                context=args.get("context") or {},
                run_id=str(args.get("run_id", "")),
            )
            res = self.orchestrator.triage(req)
            return _text_result(res.to_dict())

        return _text_result(f"Unknown tool: {name}", is_error=True)

    def serve(self, stdin=None, stdout=None) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue
            if not isinstance(request, dict):
                continue
            response = self.handle_message(request)
            if response is not None:
                out_stream.write(json.dumps(response) + "\n")
                out_stream.flush()


def main() -> None:
    load_dotenv()
    MCPServer().serve()


if __name__ == "__main__":
    main()
