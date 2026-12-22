"""Agent Memory Guard & Scoped MCP Trust Harness v1.

Zero-dependency Python 3.10+ security harness for AI agents.
"""

from .memory_guard import (
    AuditEvent,
    Decision,
    InspectionResult,
    MemoryGuard,
    MemoryRecord,
    PoisoningDetector,
    TrustTier,
)
from .mcp_policy_gate import (
    GateDecision,
    MCPPolicyGate,
    PolicyAction,
    Scope,
    ToolPolicy,
)

__all__ = [
    "AuditEvent",
    "Decision",
    "GateDecision",
    "InspectionResult",
    "MCPPolicyGate",
    "MemoryGuard",
    "MemoryRecord",
    "PoisoningDetector",
    "PolicyAction",
    "Scope",
    "ToolPolicy",
    "TrustTier",
]
__version__ = "1.0.0"
