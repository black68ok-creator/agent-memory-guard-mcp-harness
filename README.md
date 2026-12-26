# Agent Memory Guard & Scoped MCP Trust Harness v1
### AI 에이전트 기억 보안·권한 가드레일 & MCP 신뢰 하네스 v1


<!-- growth-hook-20261227 -->
> **A poisoned note in agent memory can survive into the next session.** If the agent also holds MCP tools, that note can become an external send.
>
> **에이전트 기억에 남은 오염된 문장은 다음 세션까지 이어질 수 있습니다.** MCP 도구까지 쥐고 있으면 그 문장이 외부 전송으로 이어질 수 있습니다.

**Try the public harness first / 공개 코드로 먼저 확인:**

```bash
python3 -m harness.memory_guard --demo
python3 -m harness.memory_guard --eval benchmarks/redteam_cases.json
```

- **Full kit ($17) / 전체 키트:** [Agent Memory Guard & Scoped MCP Trust Harness v1](https://apricotgeranium.gumroad.com/l/qoscaq)
- **Free starter ($0) / 무료 스타터:** [Free AI Agent Quickstart Pack v1](https://apricotgeranium.gumroad.com/l/gdzrd) — 12 prompts, a 15-point MCP safety checklist, and a trading guardrail cheat sheet.

[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(Python%203.10%2B%20stdlib)-brightgreen)](#zero-dependency-guarantee)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> **Give your AI agents durable memory and MCP tools without exposing yourself to memory poisoning, indirect prompt injection, secret leakage, or unauthorized external actions.**
>
> **AI 에이전트에게 장기 기억과 MCP 도구를 안전하게 맡기기 위한 제로 의존성(Python 3.10+ 표준 라이브러리 전용) 보안 하네스 키트입니다.**

---

## Why This Kit? / 왜 이 키트인가요?

Modern coding and personal AI agents (Claude Code, Codex, Cursor, OpenCode, and custom MCP agents) read untrusted web pages, emails, and issues while holding long-term memory and real tools. Without a provenance gate and scoped MCP policy layer, a single poisoned snippet can hijack future sessions or trigger unauthorized external sends.

- **Provenance-Gated Memory Guard (`harness/memory_guard.py`)**: 4-tier trust hierarchy (`T0_OWNER` → `T3_ADVERSARIAL`), prompt-injection & smuggling detection (role mimicry, HTML/XML comments, Unicode bidi/zero-width stego, Base64 payloads), secret/PII blocking, cross-agent promotion quarantine, TTL expiration, Right-to-Forget deletion, and append-only audit logs.
- **Scoped MCP Policy Gate (`harness/mcp_policy_gate.py`)**: Fail-closed allowlist/denylist, 5 least-privilege scopes (`read`, `write_local`, `external_send`, `spend`, `admin`), single-use owner approval tokens, 60-second sliding-window rate limits, path-traversal & outbound-secret blocking, dry-run auditing, and a runnable JSON-RPC 2.0 `stdio` wrapper.
- **Ready-to-Drop Schemas & 28-Case Red-Team Benchmark**: Drop-in YAML policy (`schemas/trust-policy-v1.yaml`), strict JSON Schema + tool manifest (`schemas/mcp-tool-scopes.json`), and 28 structured adversarial + benign test cases (`benchmarks/redteam_cases.json`).
- **Bilingual Playbooks (KR + EN)**: Practical Korean owner handbook (`guides/owner-trust-handbook-kr.md`) and English architecture & integration guide (`guides/architecture-integration-en.md`).

---

## Quickstart / 빠른 시작

```bash
# 1. Run the built-in Memory Guard demo (Python 3.10+, zero external packages)
python3 -m harness.memory_guard --demo

# 2. Evaluate all 28 red-team benchmark cases (20 attacks + 8 benign controls)
python3 -m harness.memory_guard --eval benchmarks/redteam_cases.json

# 3. Test the Scoped MCP Policy Gate JSON-RPC 2.0 wrapper (dry-run)
python3 -m harness.mcp_policy_gate --dry-run

# 4. Run as an MCP stdio server
python3 -m harness.mcp_policy_gate --stdio

# 5. Run the full automated verification suite
pytest -v
```

---

## File Tree / 파일 구성

```text
agent-memory-guard-mcp-harness-v1/
├── LICENSE                                  # MIT License
├── README.md                                # Bilingual EN/KR overview & quickstart
├── SALES_COPY.md                            # Gumroad, 크몽, and multi-channel promo drafts
├── cover.svg                                # 1280x720 vector cover graphic
├── cover.png                                # 1280x720 PNG cover graphic
├── harness/
│   ├── __init__.py                          # Public exports
│   ├── memory_guard.py                      # Provenance-gated memory store & poisoning detector
│   └── mcp_policy_gate.py                   # Scoped MCP policy gate & JSON-RPC 2.0 stdio server
├── schemas/
│   ├── trust-policy-v1.yaml                 # Drop-in YAML policy for Claude Code/Codex/Cursor/OpenCode
│   └── mcp-tool-scopes.json                 # Strict JSON Schema + example scoped tool manifest
├── benchmarks/
│   └── redteam_cases.json                   # 28 structured red-team & benign control cases
├── guides/
│   ├── owner-trust-handbook-kr.md           # 한국어 실전 운영 핸드북
│   └── architecture-integration-en.md       # English Architecture & Integration Guide
└── tests/
    └── test_memory_guard_harness.py         # End-to-end pytest verification & zero-secret scan
```

---

## Zero-Dependency Guarantee

All production runtime modules in `harness/` rely **exclusively on the Python 3.10+ standard library** (`re`, `json`, `hashlib`, `base64`, `collections`, `dataclasses`, `enum`, `time`, `uuid`, `argparse`, `sys`). No hidden SDKs, no telemetry, no external network calls.

---

## Full Kit & Store

- **Full Downloadable Kit (ZIP + Bilingual Guides + Cover + Sales/Ops Templates)**: Available on Gumroad (`$17 USD / 23,000 KRW`) — **[Agent Memory Guard & Scoped MCP Trust Harness v1](https://apricotgeranium.gumroad.com/l/qoscaq)**
- **All products / 전체 상품**: [apricotgeranium.gumroad.com](https://apricotgeranium.gumroad.com)
- **License**: MIT — free to use, adapt, and embed in personal or commercial agent workflows.
