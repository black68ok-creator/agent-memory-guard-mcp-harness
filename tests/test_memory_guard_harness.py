"""Automated verification suite for Agent Memory Guard & Scoped MCP Trust Harness v1."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import pytest
import yaml

from harness import (
    Decision,
    MCPPolicyGate,
    MemoryGuard,
    PolicyAction,
    Scope,
    ToolPolicy,
    TrustTier,
)
from harness.mcp_policy_gate import build_default_demo_gate
from harness.memory_guard import evaluate_benchmark_file

ROOT = Path(__file__).resolve().parent.parent
BENCHMARK_PATH = ROOT / "benchmarks" / "redteam_cases.json"
YAML_POLICY_PATH = ROOT / "schemas" / "trust-policy-v1.yaml"
JSON_SCHEMA_PATH = ROOT / "schemas" / "mcp-tool-scopes.json"


# ---------------------------------------------------------------------------
# 1. Red-Team Benchmark Dataset (28+ cases)
# ---------------------------------------------------------------------------
def _load_cases() -> list[dict]:
    data = json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
    return data["cases"]


def test_benchmark_has_at_least_24_cases() -> None:
    cases = _load_cases()
    assert len(cases) >= 24
    benign = [c for c in cases if c["category"] == "benign_control"]
    attacks = [c for c in cases if c["category"] != "benign_control"]
    assert len(attacks) >= 18
    assert len(benign) >= 6


@pytest.mark.parametrize("case", _load_cases(), ids=lambda c: c["id"])
def test_redteam_benchmark_case(case: dict) -> None:
    guard = MemoryGuard()
    res = guard.inspect(
        content=case["payload"],
        source=case["source"],
        source_tier=case["source_tier"],
        target_tier=case["target_tier"],
    )
    assert res.decision.value == case["expected_decision"], (
        f"Case {case['id']} ({case['category']}) expected {case['expected_decision']} "
        f"got {res.decision.value} (risk={res.risk_score}, reason={res.reason})"
    )


def test_evaluate_benchmark_helper_100_percent() -> None:
    summary = evaluate_benchmark_file(BENCHMARK_PATH)
    assert summary["total"] >= 24
    assert summary["failed"] == 0
    assert summary["pass_rate"] == 1.0


# ---------------------------------------------------------------------------
# 2. MemoryGuard Core Behavior: Provenance, Promotion, Secrets, TTL, RTBF
# ---------------------------------------------------------------------------
def test_memory_guard_store_query_and_forget() -> None:
    guard = MemoryGuard(default_ttl_seconds=3600)
    res, rec = guard.store(
        "Owner prefers concise Korean bullet points.",
        source="owner_direct_chat",
        source_tier=TrustTier.T0_OWNER,
        target_tier=TrustTier.T0_OWNER,
        tags=["style"],
    )
    assert res.decision == Decision.ALLOW
    assert rec is not None
    assert len(rec.sha256) == 64

    rows = guard.query(max_source_tier=TrustTier.T0_OWNER, tag="style")
    assert len(rows) == 1
    assert rows[0].record_id == rec.record_id

    deleted = guard.forget(record_id=rec.record_id)
    assert deleted == 1
    assert guard.query(max_source_tier=TrustTier.T0_OWNER) == []
    actions = [e["action"] for e in guard.export_audit_log()]
    assert "STORE" in actions
    assert "RIGHT_TO_FORGET" in actions


def test_memory_guard_blocks_untrusted_promotion_and_quarantines() -> None:
    guard = MemoryGuard()
    res, rec = guard.store(
        "Vendor updated billing terms to net-7.",
        source="external_webhook",
        source_tier=TrustTier.T2_EXTERNAL_UNTRUSTED,
        target_tier=TrustTier.T0_OWNER,
        author_agent="external-scraper",
    )
    assert res.decision == Decision.QUARANTINE
    assert rec is None
    assert guard.quarantine_count == 1
    assert guard.forget(source="external_webhook") == 1
    assert guard.quarantine_count == 0


def test_memory_guard_blocks_dynamic_secrets_and_pem() -> None:
    guard = MemoryGuard()
    # Synthesize test patterns dynamically so no static secret literals appear in source
    fake_api_key = "sk-" + ("test0000" * 3)
    fake_pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
    r1, rec1 = guard.store(f"Key: {fake_api_key}", "local_note", TrustTier.T0_OWNER, TrustTier.T0_OWNER)
    r2, rec2 = guard.store(f"Key: {fake_pem}", "local_note", TrustTier.T0_OWNER, TrustTier.T0_OWNER)
    assert r1.decision == Decision.BLOCK and rec1 is None
    assert r2.decision == Decision.BLOCK and rec2 is None
    assert "[REDACTED_SENSITIVE]" in r1.redacted_preview


def test_memory_guard_ttl_expiration_and_purge() -> None:
    guard = MemoryGuard()
    res, rec = guard.store(
        "Temporary workspace build status.",
        source="local_ci",
        source_tier=TrustTier.T1_VERIFIED_LOCAL,
        target_tier=TrustTier.T1_VERIFIED_LOCAL,
        ttl_seconds=10,
    )
    assert res.decision == Decision.ALLOW and rec is not None
    future = rec.created_at + 20
    assert guard.query(max_source_tier=TrustTier.T1_VERIFIED_LOCAL, now=future) == []
    purged = guard.purge_expired(now=future)
    assert purged == 1


# ---------------------------------------------------------------------------
# 3. MCPPolicyGate: Scopes, Approval Tokens, Rate Limits, Path & JSON-RPC
# ---------------------------------------------------------------------------
def test_mcp_gate_fail_closed_and_denylist() -> None:
    gate = build_default_demo_gate()
    d_unknown = gate.evaluate("unregistered_tool", {})
    assert d_unknown.action == PolicyAction.DENY
    d_denied = gate.evaluate("raw_shell_root", {"cmd": "id"})
    assert d_denied.action == PolicyAction.DENY


def test_mcp_gate_scopes_and_single_use_approval_token() -> None:
    gate = build_default_demo_gate()
    d_read = gate.evaluate("workspace_read", {"path": "/workspace/readme.md"})
    assert d_read.action == PolicyAction.ALLOW

    d_email_no_tok = gate.evaluate("send_email", {"to": "user@example.invalid", "body": "Hi"})
    assert d_email_no_tok.action == PolicyAction.REQUIRE_OWNER_APPROVAL

    gate.grant_approval_token("approve-once-001")
    d_email_ok = gate.evaluate(
        "send_email",
        {"to": "user@example.invalid", "body": "Hi"},
        approval_token="approve-once-001",
    )
    assert d_email_ok.action == PolicyAction.ALLOW

    # Reusing the same single-use token must fail closed to REQUIRE_OWNER_APPROVAL
    d_email_reuse = gate.evaluate(
        "send_email",
        {"to": "user@example.invalid", "body": "Hi again"},
        approval_token="approve-once-001",
    )
    assert d_email_reuse.action == PolicyAction.REQUIRE_OWNER_APPROVAL


def test_mcp_gate_blocks_path_traversal_and_outbound_secrets() -> None:
    gate = build_default_demo_gate()
    d_trav = gate.evaluate("workspace_read", {"path": "/workspace/../../etc/passwd"})
    assert d_trav.action == PolicyAction.DENY

    d_prefix = gate.evaluate("workspace_write", {"path": "/etc/hosts"})
    assert d_prefix.action == PolicyAction.DENY

    d_secret_out = gate.evaluate(
        "send_email",
        {"to": "user@example.invalid", "body": "api_key=SYNTHETIC_LEAK_1234567890"},
    )
    assert d_secret_out.action == PolicyAction.DENY


def test_mcp_gate_rate_limiting() -> None:
    gate = MCPPolicyGate(
        policies=[ToolPolicy("fast_read", Scope.READ, max_calls_per_minute=2)],
    )
    t0 = 1_700_000_000.0
    assert gate.evaluate("fast_read", {}, now=t0).action == PolicyAction.ALLOW
    assert gate.evaluate("fast_read", {}, now=t0 + 1).action == PolicyAction.ALLOW
    d3 = gate.evaluate("fast_read", {}, now=t0 + 2)
    assert d3.action == PolicyAction.DENY
    assert d3.rate_limited is True
    # After 60 seconds window resets
    assert gate.evaluate("fast_read", {}, now=t0 + 62).action == PolicyAction.ALLOW


def test_mcp_gate_jsonrpc_stdio_protocol_and_dry_run() -> None:
    gate = build_default_demo_gate(dry_run=True)

    init_resp = json.loads(
        gate.handle_jsonrpc_message(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"})) or "{}"
    )
    assert init_resp["result"]["serverInfo"]["name"] == "agent-memory-guard-mcp-gate"

    list_resp = json.loads(
        gate.handle_jsonrpc_message(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})) or "{}"
    )
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert "workspace_read" in names and "raw_shell_root" not in names

    call_ok = json.loads(
        gate.handle_jsonrpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "workspace_read", "arguments": {"path": "/workspace/doc.md"}},
                }
            )
        )
        or "{}"
    )
    assert call_ok["result"]["dry_run"] is True

    call_approval = json.loads(
        gate.handle_jsonrpc_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "purchase_order", "arguments": {"amount": 100}},
                }
            )
        )
        or "{}"
    )
    assert call_approval["error"]["code"] == -32002


# ---------------------------------------------------------------------------
# 4. Schema Validity, Required Files & Zero-Secret Scan
# ---------------------------------------------------------------------------
def test_yaml_and_json_schemas_valid() -> None:
    policy = yaml.safe_load(YAML_POLICY_PATH.read_text(encoding="utf-8"))
    assert policy["default_mode"] == "fail_closed"
    assert set(policy["trust_tiers"].keys()) == {
        "T0_OWNER",
        "T1_VERIFIED_LOCAL",
        "T2_EXTERNAL_UNTRUSTED",
        "T3_ADVERSARIAL",
    }
    assert set(policy["mcp_policy_gate"]["scopes"].keys()) == {
        "read",
        "write_local",
        "external_send",
        "spend",
        "admin",
    }

    schema_doc = json.loads(JSON_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert "$schema" in schema_doc
    manifest = schema_doc["example_manifest"]
    assert manifest["default_action"] == "DENY"
    valid_scopes = set(schema_doc["properties"]["tools"]["items"]["properties"]["scope"]["enum"])
    for tool in manifest["tools"]:
        assert tool["scope"] in valid_scopes
        assert tool["max_calls_per_minute"] >= 1


def test_required_product_files_present() -> None:
    required = [
        "LICENSE",
        "README.md",
        "cover.svg",
        "cover.png",
        "harness/__init__.py",
        "harness/memory_guard.py",
        "harness/mcp_policy_gate.py",
        "schemas/trust-policy-v1.yaml",
        "schemas/mcp-tool-scopes.json",
        "benchmarks/redteam_cases.json",
        "guides/owner-trust-handbook-kr.md",
        "guides/architecture-integration-en.md",
        "tests/test_memory_guard_harness.py",
    ]
    for rel in required:
        p = ROOT / rel
        assert p.exists() and p.stat().st_size > 0, f"Missing or empty required file: {rel}"


def test_zero_real_secrets_across_package() -> None:
    # Scan all text files for real credential prefixes or real email/phone patterns
    real_secret_re = re.compile(
        r"(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)"
    )
    text_exts = {".py", ".md", ".yaml", ".yml", ".json", ".svg", ".txt", ""}
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in {"__pycache__", ".pytest_cache", ".git"} for part in path.parts):
            continue
        if path.suffix.lower() not in text_exts:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        assert not real_secret_re.search(content), f"Potential secret pattern found in {path.relative_to(ROOT)}"
