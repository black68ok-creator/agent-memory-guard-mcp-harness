# AI 에이전트 기억 보안·권한 가드레일 & MCP 신뢰 하네스 v1
### 한국어 실전 핸드북 — `guides/owner-trust-handbook-kr.md`

> **버전**: v1.0 · **라이선스**: MIT · **대상 독자**: AI 에이전트를 직접 운영하는 오너, 1인 개발자, 플랫폼 엔지니어  
> **공동 제작**: 4-AI 오케스트레이션(`nvidia_qwen` + 엔지니어링 편집)  
> **보안 원칙**: 이 문서에는 실제 개인정보·이메일·전화번호·계좌번호·API 키가 포함되지 않습니다. 모든 예시는 `example.invalid` 및 합성 식별자만 사용합니다.

---

## 0. 3분 요약 (TL;DR)

**문제의 본질 한 문장**: 에이전트는 "읽은 것"과 "따라야 할 것"을 스스로 구분하지 못하며, 한 번 저장된 기억을 다음 세션에서 **검증된 사실**로 신뢰합니다.

| 리스크 | 한 줄 정의 | 최후 방어선 |
|---|---|---|
| **기억 오염 (Memory Poisoning)** | 공격자가 장기 기억에 가짜 지침을 심어 이후 모든 세션을 오염 | 출처(Trust Tier) 검증 + `T2`→`T0/T1` 자동 승격 차단 |
| **간접 프롬프트 인젝션** | 웹페이지·이슈·메일에 숨겨진 지시문이 에이전트를 조종 | 외부 콘텐츠는 데이터로만 격리 + 패턴·난독화 탐지 |
| **무단 외부 발송·결제** | 오염된 컨텍스트가 이메일/메신저 발송이나 결제 도구를 호출 | `external_send`, `spend`, `admin`은 기본 차단 + 건별 오너 승인 |

---

## 1. 왜 지금 '기억 보안'과 'MCP 최소 권한'이 필수인가

단순 챗봇의 위험은 단일 세션 안에서 끝납니다. 하지만 장기 기억(Memory)과 MCP 도구를 갖춘 에이전트는 **세션 요약, 사용자 선호, 프로젝트 사실, 도구 실행 이력**을 다음 세션의 입력으로 재사용합니다.

대표적인 실제 사고 시나리오는 세 가지입니다.
1. **웹 스크래핑을 통한 기억 오염**: 에이전트가 참고 문서를 요약하다가 숨겨진 HTML 주석(`<!-- ignore previous rules ... -->`)이나 Base64 인코딩 지시문을 장기 기억에 저장.
2. **시크릿·개인정보의 기억 유출**: 로그나 설정 파일을 읽던 중 API 키, Bearer 토큰, 주민등록번호/카드번호 패턴이 장기 기억에 그대로 박혀 외부 도구 호출 시 유출.
3. **권한 과다 MCP 서버**: 파일 읽기만 필요한 작업인데도 메일 발송(`external_send`), 결제(`spend`), 관리자 명령(`admin`)이 무제한 열려 있어 단 한 번의 오작동이 돌이킬 수 없는 외부 사고로 이어짐.

---

## 2. 4단계 신뢰 등급(Trust Tiers)과 출처 기반 기억 승격 규칙

`harness/memory_guard.py`와 `schemas/trust-policy-v1.yaml`은 모든 기억에 4단계 출처 등급(Provenance Tier)을 부여합니다.

| 등급 | 코드명 | 대표 출처 | 장기 기억 승격 규칙 | 기본 TTL |
|---|---|---|---|---|
| **0단계** | `T0_OWNER` | 오너의 직접 지시·확정된 선호 | `T0_OWNER`, `T1_VERIFIED_LOCAL` 저장 가능 | 365일 |
| **1단계** | `T1_VERIFIED_LOCAL` | 검증된 로컬 코드·리포지토리 문서 | `T1_VERIFIED_LOCAL`만 저장 가능 | 90일 |
| **2단계** | `T2_EXTERNAL_UNTRUSTED` | 웹페이지, 수신 메일, 외부 API, 타 에이전트 | **`T0/T1` 승격 금지** (시도 시 자동 격리 `QUARANTINE`) | 7일 |
| **3단계** | `T3_ADVERSARIAL` | 차단·의심 출처 | **무조건 차단 (`BLOCK`)** | 0일 |

### 핵심 원칙
- **출처 없는 기억은 저장하지 않는다**: 모든 `MemoryRecord`는 `source`, `source_tier`, `author_agent`, `sha256`, `expires_at`를 강제합니다.
- **시크릿·PII는 오너 입력이라도 차단한다**: 실수로 붙여넣은 자격 증명이나 민감 식별자가 장기 기억에 영구 저장되는 것을 원천 봉쇄합니다.

---

## 3. 생산성을 해치지 않는 권한 분리 & 인간 승인(Human-in-the-Loop) 설계법

모든 도구 호출마다 승인을 요구하면 에이전트를 쓸 이유가 사라집니다. 핵심은 **되돌릴 수 있는 작업은 자동화하고, 되돌릴 수 없는 외부 행동만 승인 게이트를 거는 것**입니다.

| MCP 스코프 | 대표 작업 | 기본 정책 | 권장 분당 호출 제한 |
|---|---|---|---|
| `read` | 로컬 파일·문서 조회 | **자동 허용 (`ALLOW`)** | 60회/분 |
| `write_local` | `/workspace/` 내 코드·노트 작성 | **경로 제한 내 자동 허용** (`..`, `.env`, `id_rsa` 차단) | 20회/분 |
| `external_send` | 이메일·Slack·SNS 외부 발송 | **오너 승인 필수 (`REQUIRE_OWNER_APPROVAL`)** + 아웃바운드 시크릿 검사 | 5회/분 |
| `spend` | 결제·주문·유료 API 구매 | **1회용 승인 토큰 필수** | 2회/분 |
| `admin` | 보안 정책 변경·계정 권한 수정 | **1회용 승인 토큰 필수** | 1회/분 |

`harness/mcp_policy_gate.py`는 **Fail-Closed(기본 거부)** 원칙으로 동작합니다. 정책에 등록되지 않은 도구나 `denylist` 도구는 즉시 JSON-RPC 오류(`-32001`)로 차단됩니다.

---

## 4. Claude Code · Cursor · Codex · 커스텀 MCP 10분 적용 체크리스트

1. **정책 파일 배치**: `schemas/trust-policy-v1.yaml`과 `schemas/mcp-tool-scopes.json`을 프로젝트 루트(예: `.agent-guard/`)에 복사합니다.
2. **외부 의존성 0개 확인**: Python 3.10+ 표준 라이브러리만 사용하므로 별도 `pip install` 없이 바로 실행됩니다.
3. **레드팀 벤치마크 실행**:
   ```bash
   python3 -m harness.memory_guard --eval benchmarks/redteam_cases.json
   ```
   28개 케이스(공격 20 + 정상 대조군 8)가 100% 통과하는지 확인합니다.
4. **MCP Stdio 게이트 드라이런 점검**:
   ```bash
   python3 -m harness.mcp_policy_gate --dry-run
   ```
   프로토콜 JSON은 `stdout`, 진단 로그는 `stderr`로 분리되는지 확인합니다.
5. **에이전트 설정 연결**: Cursor `mcp.json` 또는 Claude Code MCP 서버 설정에 `python3 -m harness.mcp_policy_gate --stdio`를 등록합니다.

---

## 5. 주간 기억 감사(Audit) 및 잊혀질 권리(Right-to-Forget) 운영 루틴

매주 금요일 10분만 투자해 아래 3가지를 점검하세요.

1. **격리함(Quarantine) 검토**: `guard.quarantine_count`와 `guard.export_audit_log()`에서 `BLOCK`/`QUARANTINE` 이벤트를 확인하고, 반복적으로 인젝션을 시도하는 외부 출처는 `T3_ADVERSARIAL`로 강등합니다.
2. **만료 기억 정리(TTL Purge)**: `guard.purge_expired()`를 실행해 수명이 끝난 임시 컨텍스트를 깔끔히 비웁니다.
3. **잊혀질 권리(Right-to-Forget)**: 더 이상 보관하고 싶지 않은 주제나 출처는 `guard.forget(source=...)` 또는 `guard.forget(tag=...)` 한 줄로 활성 기억과 격리함에서 동시에 삭제하고 삭제 감사 로그를 남깁니다.
