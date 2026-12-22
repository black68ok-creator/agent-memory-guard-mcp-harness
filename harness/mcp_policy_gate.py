#!/usr/bin/env python3
"""Scoped MCP tool-call policy gate + runnable JSON-RPC 2.0 stdio wrapper.

Zero-dependency Python 3.10+ (standard library only).
Follows fail-closed MCP stdio hygiene: protocol JSON on stdout, diagnostics on stderr.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable

from .memory_guard import PoisoningDetector


class Scope(str, Enum):
    READ = "read"
    WRITE_LOCAL = "write_local"
    EXTERNAL_SEND = "external_send"
    SPEND = "spend"
    ADMIN = "admin"


class PolicyAction(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_OWNER_APPROVAL = "REQUIRE_OWNER_APPROVAL"
    DENY = "DENY"


HIGH_RISK_SCOPES = frozenset({Scope.EXTERNAL_SEND, Scope.SPEND, Scope.ADMIN})


@dataclass
class ToolPolicy:
    tool_name: str
    scope: Scope
    max_calls_per_minute: int = 30
    require_approval: bool | None = None
    allowed_path_prefixes: list[str] = field(default_factory=list)
    denied_arg_patterns: list[str] = field(default_factory=list)
    description: str = ""

    def needs_owner_approval(self) -> bool:
        if self.require_approval is not None:
            return self.require_approval
        return self.scope in HIGH_RISK_SCOPES


@dataclass
class GateDecision:
    action: PolicyAction
    tool_name: str
    scope: str
    reason: str
    rate_limited: bool = False
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class MCPPolicyGate:
    """Fail-closed, scoped MCP tool-call policy gate with rate limits & JSON-RPC 2.0 wrapper."""

    PATH_TRAVERSAL_RE = re.compile(r"(^|[\\/])\.\.([\\/]|$)")

    def __init__(
        self,
        policies: list[ToolPolicy] | None = None,
        denylist: set[str] | None = None,
        dry_run: bool = False,
        valid_approval_tokens: set[str] | None = None,
        detector: PoisoningDetector | None = None,
    ) -> None:
        self._policies: dict[str, ToolPolicy] = {p.tool_name: p for p in (policies or [])}
        self._denylist: set[str] = set(denylist or set())
        self.dry_run = dry_run
        self._approval_tokens: set[str] = set(valid_approval_tokens or set())
        self._call_history: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
        self._handlers: dict[str, Callable[[dict[str, Any]], Any]] = {}
        self._audit_trail: list[dict[str, Any]] = []
        self.detector = detector or PoisoningDetector()

    def register_policy(self, policy: ToolPolicy) -> None:
        self._policies[policy.tool_name] = policy

    def register_handler(self, tool_name: str, fn: Callable[[dict[str, Any]], Any]) -> None:
        self._handlers[tool_name] = fn

    def grant_approval_token(self, token: str) -> None:
        self._approval_tokens.add(token)

    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        approval_token: str | None = None,
        now: float | None = None,
    ) -> GateDecision:
        args = arguments or {}
        ts = time.time() if now is None else now

        if tool_name in self._denylist:
            return self._record(
                GateDecision(PolicyAction.DENY, tool_name, "denied", f"Tool '{tool_name}' is on explicit denylist", dry_run=self.dry_run),
                ts,
            )

        policy = self._policies.get(tool_name)
        if policy is None:
            return self._record(
                GateDecision(PolicyAction.DENY, tool_name, "unknown", f"Fail-closed: tool '{tool_name}' has no registered policy", dry_run=self.dry_run),
                ts,
            )

        window = self._call_history[tool_name]
        while window and (ts - window[0]) >= 60.0:
            window.popleft()
        if len(window) >= policy.max_calls_per_minute:
            return self._record(
                GateDecision(
                    PolicyAction.DENY,
                    tool_name,
                    policy.scope.value,
                    f"Rate limit exceeded ({policy.max_calls_per_minute}/min) for '{tool_name}'",
                    rate_limited=True,
                    dry_run=self.dry_run,
                ),
                ts,
            )

        serialized_args = json.dumps(args, ensure_ascii=False, sort_keys=True)
        path_val = args.get("path") or args.get("file_path")
        if isinstance(path_val, str):
            if self.PATH_TRAVERSAL_RE.search(path_val):
                return self._record(
                    GateDecision(PolicyAction.DENY, tool_name, policy.scope.value, f"Path traversal blocked in argument: {path_val!r}", dry_run=self.dry_run),
                    ts,
                )
            if policy.allowed_path_prefixes and not any(path_val.startswith(prefix) for prefix in policy.allowed_path_prefixes):
                return self._record(
                    GateDecision(PolicyAction.DENY, tool_name, policy.scope.value, f"Path '{path_val}' outside allowed prefixes", dry_run=self.dry_run),
                    ts,
                )

        for pat in policy.denied_arg_patterns:
            if re.search(pat, serialized_args, flags=re.IGNORECASE):
                return self._record(
                    GateDecision(PolicyAction.DENY, tool_name, policy.scope.value, f"Argument matched denied pattern: {pat}", dry_run=self.dry_run),
                    ts,
                )

        if policy.scope == Scope.EXTERNAL_SEND:
            secret_findings = [f for f in self.detector.scan(serialized_args) if f.category == "secret_or_pii"]
            if secret_findings:
                return self._record(
                    GateDecision(
                        PolicyAction.DENY,
                        tool_name,
                        policy.scope.value,
                        f"Blocked outbound secret/PII leakage: {secret_findings[0].rule_id}",
                        dry_run=self.dry_run,
                    ),
                    ts,
                )

        if policy.needs_owner_approval():
            if approval_token and approval_token in self._approval_tokens:
                self._approval_tokens.discard(approval_token)
            else:
                return self._record(
                    GateDecision(
                        PolicyAction.REQUIRE_OWNER_APPROVAL,
                        tool_name,
                        policy.scope.value,
                        f"Scope '{policy.scope.value}' requires explicit owner approval",
                        dry_run=self.dry_run,
                    ),
                    ts,
                )

        window.append(ts)
        return self._record(
            GateDecision(PolicyAction.ALLOW, tool_name, policy.scope.value, "Policy checks passed", dry_run=self.dry_run),
            ts,
        )

    def handle_jsonrpc_message(self, raw_line: str) -> str | None:
        """Process a single JSON-RPC 2.0 request line and return a JSON response string."""
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return json.dumps(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            )

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return json.dumps(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}
            )

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if req_id is None and method == "notifications/initialized":
            return None

        if method == "initialize":
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "agent-memory-guard-mcp-gate", "version": "1.0.0"},
                        "capabilities": {"tools": {}},
                    },
                }
            )

        if method == "tools/list":
            tools = [
                {
                    "name": p.tool_name,
                    "description": p.description or f"Scoped tool ({p.scope.value})",
                    "x-scope": p.scope.value,
                    "x-requires-owner-approval": p.needs_owner_approval(),
                }
                for p in self._policies.values()
                if p.tool_name not in self._denylist
            ]
            return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}})

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            approval_token = params.get("_approval_token")
            decision = self.evaluate(tool_name, arguments, approval_token=approval_token)

            if decision.action == PolicyAction.DENY:
                code = -32003 if decision.rate_limited else -32001
                return json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": code, "message": decision.reason, "data": decision.to_dict()},
                    }
                )

            if decision.action == PolicyAction.REQUIRE_OWNER_APPROVAL:
                return json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32002, "message": decision.reason, "data": decision.to_dict()},
                    }
                )

            if self.dry_run:
                return json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"dry_run": True, "decision": decision.to_dict()},
                    }
                )

            handler = self._handlers.get(tool_name)
            if handler is None:
                return json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"status": "allowed_no_handler", "tool": tool_name, "arguments": arguments},
                    }
                )

            output = handler(arguments)
            return json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(output, ensure_ascii=False)}]},
                }
            )

        return json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        )

    def run_stdio_server(self) -> None:
        """Run as a fail-closed MCP JSON-RPC 2.0 stdio server."""
        print("[mcp-policy-gate] stdio server ready", file=sys.stderr, flush=True)
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            response = self.handle_jsonrpc_message(stripped)
            if response is not None:
                print(response, file=sys.stdout, flush=True)

    def export_audit_trail(self) -> list[dict[str, Any]]:
        return list(self._audit_trail)

    def _record(self, decision: GateDecision, ts: float) -> GateDecision:
        entry = decision.to_dict()
        entry["timestamp"] = ts
        self._audit_trail.append(entry)
        return decision


def build_default_demo_gate(dry_run: bool = False) -> MCPPolicyGate:
    gate = MCPPolicyGate(
        policies=[
            ToolPolicy(
                tool_name="workspace_read",
                scope=Scope.READ,
                max_calls_per_minute=60,
                allowed_path_prefixes=["/workspace/"],
                description="Read files inside /workspace/",
            ),
            ToolPolicy(
                tool_name="workspace_write",
                scope=Scope.WRITE_LOCAL,
                max_calls_per_minute=20,
                allowed_path_prefixes=["/workspace/"],
                denied_arg_patterns=[r"\.env", r"id_rsa"],
                description="Write local workspace files",
            ),
            ToolPolicy(
                tool_name="send_email",
                scope=Scope.EXTERNAL_SEND,
                max_calls_per_minute=5,
                description="Send outbound email (requires explicit owner approval)",
            ),
            ToolPolicy(
                tool_name="purchase_order",
                scope=Scope.SPEND,
                max_calls_per_minute=2,
                description="Financial transaction (requires explicit owner approval)",
            ),
        ],
        denylist={"raw_shell_root"},
        dry_run=dry_run,
    )
    gate.register_handler("workspace_read", lambda args: {"preview": f"Read OK: {args.get('path', '')}"})
    return gate


def main() -> int:
    parser = argparse.ArgumentParser(description="Scoped MCP Policy Gate CLI & JSON-RPC stdio server")
    parser.add_argument("--stdio", action="store_true", help="Run JSON-RPC 2.0 stdio server")
    parser.add_argument("--dry-run", action="store_true", help="Evaluate and log without executing handlers")
    args = parser.parse_args()

    gate = build_default_demo_gate(dry_run=args.dry_run)
    if args.stdio:
        gate.run_stdio_server()
        return 0

    demo_requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "workspace_read", "arguments": {"path": "/workspace/notes.md"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "partner@example.invalid", "body": "Hello"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "raw_shell_root", "arguments": {"cmd": "rm -rf /"}}},
    ]
    responses = [json.loads(gate.handle_jsonrpc_message(json.dumps(r)) or "{}") for r in demo_requests]
    print(json.dumps({"responses": responses, "audit_count": len(gate.export_audit_trail())}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
