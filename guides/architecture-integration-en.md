# Agent Memory Guard & Scoped MCP Trust Harness v1
## Architecture & Integration Guide — `guides/architecture-integration-en.md`

> **Version**: 1.0.0 | **Runtime**: Python 3.10+ (Zero Dependencies, Stdlib Only) | **License**: MIT  
> **Co-created with**: Multi-AI Orchestration (`nvidia_nemotron` + `copilot_cli` + engineering polish)

---

## 1. System Architecture

### High-Level Data Flow

```text
┌──────────────────────┐
│   Untrusted Input    │  (Web fetch, inbound email, external agent, tool output)
└──────────┬───────────┘
           │
           ▼
┌────────────────────────────────────────────────────────────────────┐
│  MEMORY GUARD (harness/memory_guard.py)                            │
│  ┌──────────────────┐  ┌─────────────────────┐  ┌───────────────┐  │
│  │ Provenance Gate  │→ │ Poisoning & Secret  │→ │ TTL / RTBF &  │  │
│  │ (T0..T3 Tiers &  │  │ Detector (Injection,│  │ Append-Only   │  │
│  │ Promotion Rules) │  │ B64, Bidi, PII/Key) │  │ Audit Log     │  │
│  └──────────────────┘  └─────────────────────┘  └───────────────┘  │
└──────────┬─────────────────────────────────────────────────────────┘
           │ ALLOW / QUARANTINE / BLOCK
           ▼
┌────────────────────────────────────────────────────────────────────┐
│  SCOPED MCP POLICY GATE (harness/mcp_policy_gate.py)               │
│  ┌──────────────────┐  ┌─────────────────────┐  ┌───────────────┐  │
│  │ Fail-Closed      │→ │ Scope & Arg Guard   │→ │ Single-Use    │  │
│  │ Allow/Denylist + │  │ (Path Prefix, No ..,│  │ Owner Approval│  │
│  │ 60s Rate Limit   │  │ Outbound SecretChk) │  │ (-32002 Gate) │  │
│  └──────────────────┘  └─────────────────────┘  └───────────────┘  │
└──────────┬─────────────────────────────────────────────────────────┘
           │ JSON-RPC 2.0 stdout (diagnostics strictly on stderr)
           ▼
┌──────────────────────┐
│  Scoped Tool Handler │
└──────────────────────┘
```

---

## 2. Threat Model & Standards Alignment

| Standard / Reference | Threat Mitigated | Implementation in Harness v1 |
|---|---|---|
| **OWASP Agent Memory Guard** | Persistent memory poisoning & untrusted context elevation | 4-tier provenance (`T0_OWNER`..`T3_ADVERSARIAL`), cross-agent promotion quarantine, SHA-256 integrity hashing |
| **MAPLE-Guard / MemGate** | Indirect prompt injection & instruction smuggling | Multi-rule `PoisoningDetector` covering role mimicry, HTML/XML smuggling, Unicode bidi/zero-width stego, and decoded Base64 payloads |
| **Scoped MCP (SSMCP)** | Over-privileged MCP tool execution & silent external side effects | Fail-closed `MCPPolicyGate` with 5 scopes (`read`, `write_local`, `external_send`, `spend`, `admin`), sliding-window rate limits, and single-use owner approval tokens |
| **MCP Stdio Hygiene** | Protocol corruption or silent fallback bypass | JSON-RPC 2.0 traffic strictly on `stdout`, diagnostics on `stderr`, explicit JSON-RPC error codes (`-32001` Deny, `-32002` Approval Required, `-32003` Rate Limited) |

---

## 3. Drop-in Integration Recipes

### A. Zero-Dependency Prerequisites

No third-party runtime packages are required. Only Python 3.10+ standard library is used for `harness/`.

```bash
# Verify memory guard against all 28 red-team benchmark cases
python3 -m harness.memory_guard --eval benchmarks/redteam_cases.json

# Run the scoped MCP policy gate demo in dry-run mode
python3 -m harness.mcp_policy_gate --dry-run
```

### B. Claude Code / Cursor / Codex / OpenCode (MCP stdio Wrapper)

Point your agent's MCP server configuration (e.g., Cursor `mcp.json` or Claude Code MCP settings) to the stdio wrapper:

```json
{
  "mcpServers": {
    "agent-memory-guard-gate": {
      "command": "python3",
      "args": ["-m", "harness.mcp_policy_gate", "--stdio"],
      "cwd": "/path/to/agent-memory-guard-mcp-harness-v1"
    }
  }
}
```

Customize your organization's defaults in `schemas/trust-policy-v1.yaml` and validate tool manifests against `schemas/mcp-tool-scopes.json`.

### C. Custom Python Agent Integration

```python
from harness import (
    MCPPolicyGate,
    MemoryGuard,
    PolicyAction,
    Scope,
    ToolPolicy,
    TrustTier,
)

guard = MemoryGuard()
result, record = guard.store(
    content="Owner prefers concise daily summaries at 09:00 KST.",
    source="owner_direct_chat",
    source_tier=TrustTier.T0_OWNER,
    target_tier=TrustTier.T0_OWNER,
    tags=["preferences"],
)

gate = MCPPolicyGate(
    policies=[
        ToolPolicy("workspace_read", Scope.READ, max_calls_per_minute=60, allowed_path_prefixes=["/workspace/"]),
        ToolPolicy("send_email", Scope.EXTERNAL_SEND, max_calls_per_minute=5),
    ],
    denylist={"raw_shell_root"},
)

decision = gate.evaluate("send_email", {"to": "partner@example.invalid", "body": "Weekly update"})
assert decision.action == PolicyAction.REQUIRE_OWNER_APPROVAL
```

---

## 4. Operational Playbook

1. **Dry-Run Before Production**: Initialize `MCPPolicyGate(..., dry_run=True)` to log all tool-call decisions without side effects.
2. **Continuous Red-Teaming**: Run `pytest -q` on every policy edit to verify 100% pass across all 28 benchmark cases (20 adversarial + 8 benign controls).
3. **TTL & Right-to-Forget (RTBF)**: Schedule `guard.purge_expired()` daily and call `guard.forget(source=...)` or `guard.forget(tag=...)` whenever an owner requests deletion; every deletion writes an immutable audit event.
