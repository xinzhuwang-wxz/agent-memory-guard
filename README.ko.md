<h1 align="center">agent-memory-guard</h1>

<p align="center">
  <strong>AI 에이전트의 메모리에서 PII, 시크릿, 민감한 데이터를 스캔합니다. 한 명령, 구성 없음.</strong>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://nodejs.org/en/download/"><img src="https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen" alt="Node >= 18"></a>
  <a href="https://www.npmjs.com/package/agent-memory-guard"><img src="https://img.shields.io/npm/v/agent-memory-guard" alt="npm version"></a>
  <img src="https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white" alt="TypeScript 5.x">
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="README.zh-CN.md">中文</a> · <strong>한국어</strong>
</p>

> **당신의 AI 에이전트가 기억해서는 안 되는 것들을 기억하고 있습니다.** 매 대화마다 AI 코딩 어시스턴트는 로컬 파일과 벡터 데이터베이스에 API 키, 접근 자격증명, 개인식별정보(PII), 내부 URL을 조용히 축적합니다. RAG 파이프라인의 벡터 스토어는 임베딩 역전 공격으로 학습 데이터를 유출하고, RAG 포이즈닝으로 악성 명령을 주입할 수 있습니다. 현재 AI 에이전트 메모리를 종합적으로 감사하는 도구는 없습니다. **agent-memory-guard는 에이전트 설정, 채팅 기록, 도구 로그, MCP 설정, Git 히스토리, 그리고 벡터 데이터베이스를 한 번의 스캔으로 커버하는 최초의 보안 도구입니다** — Chroma, Pinecone, pgvector를 위한 4단계 딥 보안 감사를 포함합니다.

## 왜 이것이 필요한가

AI 코딩 에이전트(Claude Code, Cursor, Copilot, Windsurf, Gemini CLI 및 기타)는 코드 컨텍스트, 채팅 히스토리, 구성을 메모리 파일과 로컬 데이터베이스에 저장합니다. 시간이 지나면서 PII, 시크릿, 자격증명, 민감한 URL, 주입 공격 패턴이 축적될 수 있습니다. **agent-memory-guard**는 이러한 메모리 소스를 탐색하고 스캔하여 에이전트와 실수로 공유된 내용을 식별합니다.

## 빠른 시작

```bash
# 구성 없이 현재 디렉토리 스캔
npx agent-memory-guard scan

# CI 모드 (최소한의 출력, critical/high에서 종료 코드 1)
npx agent-memory-guard ci --preset balanced

# pre-commit 훅을 설치하여 커밋 전에 누출 방지
npx agent-memory-guard install-hook

# 특정 메모리 타입만 스캔 (에이전트 구성, 채팅 히스토리 등)
npx agent-memory-guard scan --source chat-history

# 자동화를 위한 JSON 출력
npx agent-memory-guard scan --json
```

## 탐지하는 항목

**275+ 패턴** 14개의 탐지 카테고리에 걸쳐:

| 카테고리 | 예제 |
|----------|------|
| **PII** (51개 패턴) | 이메일, SSN, 신용카드, 전화 (12개국), 여권, IBAN, 암호화폐 지갑 |
| **시크릿** (140개 패턴) | AWS, GCP, Azure, OpenAI, Anthropic, Stripe, GitHub, Slack, 60+ 서비스 |
| **주입** (7개 패턴) | 프롬프트 주입, 역할 재정의, 정보 탈취, 탈옥 |
| **훅 보안** (6개 패턴) | 위험한 쉘 명령, 환경 변수 유출, 민감한 경로 쓰기 |
| **MCP 보안** (5개 패턴) | 하드코딩된 자격증명, 쉘 인터프리터, 와일드카드 권한 |
| **인증 보안** (8개 패턴) | JWT 조작, IDOR, 세션 고정, 인증 우회 |
| **네트워크 보안** (다양함) | SSRF, 오픈 리다이렉트, DNS 리바인딩 |
| **API 보안** (다양함) | 누락된 인증, 대량 할당, CORS 오류 구성 |
| **LLM 보안** (다양함) | RAG 포이즈닝, 프롬프트 누출, 탈옥 탐지 |
| **공급망** (다양함) | 종속성 혼동, 타이포스쿼팅 |
| **데이터 노출** (다양함) | 상세한 오류 메시지, 디버그 엔드포인트, 디렉토리 나열 |
| **예외 처리** (다양함) | 빈 catch, 무시된 오류 |
| **모바일 보안** (다양함) | 안전하지 않은 저장소, 인증서 고정 우회 |
| **민감한 데이터** (10개 패턴) | 내부 URL, 금액, 기밀 표시 |

## 스캔되는 메모리 소스

기본적으로 **9개 소스 타입**을 스캔합니다:

- **agent-config** — 에이전트 구성 파일 (~/.claude/, ~/.cursor/, .vscode/settings.json 등)
- **memory-file** — 에이전트 메모리 프론트매터 파일 (예: Claude Code 메모리)
- **chat-history** — 채팅 로그 및 대화 히스토리
- **tool-log** — 도구 실행 로그 및 출력
- **mcp-config** — MCP 서버 구성 및 자격증명
- **git-commit** — 최근 git 커밋 (구성 가능한 깊이, 기본 50)
- **vector-chroma** — Chroma 벡터 데이터베이스 스캔 (--chroma-path 사용)
- **vector-pinecone** — Pinecone 벡터 스토어 스캔 (--pinecone-key 사용)
- **vector-pgvector** — PostgreSQL pgvector 스캔 (--pgvector-url 사용)

## 자동 탐지되는 AI 클라이언트

- Claude Code
- Claude Desktop
- Cursor
- VS Code with extensions
- Windsurf
- Gemini CLI
- Amazon Q
- Kiro
- Codex CLI
- Aider
- Continue
- Generic memory files

## CLI 참조

### scan

상세한 보고와 함께 주요 스캔 명령입니다.

```bash
npx agent-memory-guard scan [directory] [options]
```

**옵션:**

| 옵션 | 타입 | 설명 |
|------|------|------|
| `--json` | flag | JSON 형식으로 출력 |
| `--html` | flag | HTML 보고서 생성 (agent-memory-report.html로 저장) |
| `--sarif` | flag | GitHub Code Scanning용 SARIF JSON으로 출력 |
| `--source <type>` | string | 특정 소스만 스캔: agent-config, memory-file, chat-history, tool-log, mcp-config, git-commit, vector-chroma, vector-pinecone, vector-pgvector |
| `--verbose` | flag | 발견 항목별 상세 정보 표시: 탐지기, 신뢰도, 패턴, 권장 사항 |
| `--no-git` | flag | git 히스토리 스캔 건너뛰기 |
| `--git-depth <n>` | number | 스캔할 git 커밋 수 (기본값: 50) |
| `--global` | flag | 전역 에이전트 구성도 스캔 (~/.claude/, ~/.cursor/ 등) |
| `--staged` | flag | 스테이징된 변경 사항만 스캔 (pre-commit 훅용) |
| `--diff <ref>` | string | ref 이후 변경 사항만 스캔 (예: HEAD~5, main) |
| `--preset <preset>` | string | 정책 프리셋: strict \| balanced \| permissive |
| `--policy <path>` | string | 사용자 지정 정책 파일 경로 (.amg.policy.json) |
| `--save-baseline` | flag | 현재 결과를 기준으로 저장 (향후 비교용) |
| `--check-baseline` | flag | 저장된 기준과 비교 |
| `--confidence-min <n>` | number | 신뢰도 임계값 이하 결과 필터링 (0-1) |
| `--severity-map <path>` | string | 타입→심각도 오버라이드가 포함된 JSON 파일 |
| `--patterns <dir>` | string | 사용자 지정 .amg/patterns/ 파일 디렉토리 재정의 |
| `--redact-mode <mode>` | string | 출력 난독화: redact \| replace \| hash (기본값: redact) |
| `--export-mapping <file>` | string | 원본→익명화된 값 매핑을 JSON으로 작성 |
| `--llm <mode>` | string | LLM 탐지 활성화: local (Ollama) \| api (Claude/OpenAI) |
| `--llm-model <name>` | string | LLM 모델 이름 (기본값: claude-3-haiku-20240307) |
| `--chroma-path <path>` | string | Chroma SQLite 데이터베이스 경로 |
| `--pinecone-key <key>` | string | Pinecone API 키 (또는 PINECONE_API_KEY 환경 변수) |
| `--pinecone-index <name>` | string | Pinecone 인덱스 이름 |
| `--pgvector-url <url>` | string | pgvector용 PostgreSQL 연결 문자열 (또는 PG_VECTOR_URL 환경 변수) |
| `--pgvector-table <name>` | string | 벡터가 포함된 테이블 이름 |
| `--pgvector-embedding <col>` | string | 임베딩 컬럼 이름 (기본값: "embedding") |
| `--pgvector-text <col>` | string | 텍스트 콘텐츠 컬럼 이름 (기본값: "content") |
| `--vector-stages <stages>` | string | 실행할 스테이지 번호 (쉼표 구분, 기본값: "1,2") |
| `--vector-strategy <mode>` | string | 스캔 전략: layered \| budget |
| `--vector-budget <seconds>` | number | 벡터 스캔 시간 예산 |
| `--embedding-endpoint <url>` | string | Stage 4 임베딩 역전 탐지를 위한 커스텀 임베딩 API 엔드포인트 |
| `--no-sample` | flag | 대용량 파일 샘플링 비활성화 (전체 파일 스캔) |
| `--compliance` | flag | 컴플라이언스 매핑 활성화 (GDPR, HIPAA, SOC 2, PCI-DSS, NIST) |
| `--compliance-framework <fw>` | string | 특정 프레임워크: gdpr \| hipaa \| soc2 \| pci-dss \| nist \| all |
| `--no-cache` | flag | 증분 스캔 캐시 비활성화 (더 느리지만 더 철저함) |
| `--strict-cache` | flag | 캐시 검증을 위해 콘텐츠 해시 사용 (더 느리지만 더 정확함) |
| `--timeout <seconds>` | number | 스캔의 시간 제한 (타임아웃 후 나머지 소스 건너뛰기) |
| `--show-raw` | flag | 난독화되지 않은 민감한 값 출력에 표시 (주의!) |

**예제:**

```bash
npx agent-memory-guard scan . \
  --preset balanced \
  --compliance-framework gdpr \
  --json > results.json
```

### ci

최소한의 기계 판독 가능한 출력을 사용하는 CI/CD 모드입니다.

```bash
npx agent-memory-guard ci [directory] [options]
```

**옵션:**

| 옵션 | 설명 |
|------|------|
| `--preset <preset>` | 정책 프리셋: strict \| balanced \| permissive |
| `--policy <path>` | 정책 구성 파일 경로 |
| `--staged` | 스테이징된 변경 사항만 스캔 |
| `--check-baseline` | 저장된 기준과 비교 |

종료 코드:
- **0** — critical/high 결과 없음 (또는 정책 범위 내)
- **1** — critical 또는 high 결과 탐지됨
- **2** — 스캔 오류

**예제:**

```bash
npx agent-memory-guard ci --preset balanced
```

### list-sources

스캔하지 않고 탐색된 메모리 소스를 표시합니다.

```bash
npx agent-memory-guard list-sources [directory]
```

**예제 출력:**

```
Found 5 memory sources:

  [agent-config] Claude Code memory
    /Users/alice/.claude/memory.md
  [chat-history] Claude session log
    /Users/alice/.claude/chat-history/session-123.jsonl
  [mcp-config] MCP servers configuration
    /Users/alice/.claude/mcp.json
  [git-commit] Recent commits
    /Users/alice/my-project/.git
  [memory-file] Generic memory file
    /Users/alice/my-project/memory.json
```

### install-hook

커밋 전에 스테이징된 변경 사항을 스캔하도록 git pre-commit 훅으로 설치합니다.

```bash
npx agent-memory-guard install-hook
```

민감한 데이터가 있는 커밋을 차단합니다. `git commit --no-verify`로 오버라이드할 수 있습니다 (권장하지 않음).

### uninstall-hook

pre-commit 훅을 제거합니다.

```bash
npx agent-memory-guard uninstall-hook
```

### init

프로젝트용 구성 파일을 생성합니다.

```bash
npx agent-memory-guard init [options]
```

**옵션:**

| 옵션 | 설명 |
|------|------|
| `--github-actions` | GitHub Actions 워크플로우 생성 |
| `--policy` | .amg.policy.json 생성 |
| `--ignore` | .memoryguardignore 생성 |
| `--all` | 모든 구성 파일 생성 |

**예제:**

```bash
npx agent-memory-guard init --github-actions --policy
```

### sbom

CycloneDX 형식으로 소프트웨어 부품 명세서(SBOM)를 생성합니다.

```bash
npx agent-memory-guard sbom [directory]
```

### abom

탐지된 에이전트 클라이언트 및 해당 구성의 에이전트 부품 명세서(ABOM)를 생성합니다.

```bash
npx agent-memory-guard abom [directory] [options]
```

**옵션:**

| 옵션 | 설명 |
|------|------|
| `--cross-skill` | 크로스 스킬 종속성 포함 |

### clients

이 시스템에 설치된 AI 에이전트 클라이언트를 탐지합니다.

```bash
npx agent-memory-guard clients
```

**예제 출력:**

```
Detected AI agent clients:

  ✓ Claude Code (v1.42.0)
    Path: /Users/alice/Library/Application Support/Code/User/globalStorage/anthropic.claude-dev
  ✓ Cursor (v0.33.0)
    Path: /Users/alice/.cursor
  ✓ Windsurf (v1.2.0)
    Path: /Users/alice/.windsurf
```

## CI/CD 통합

### GitHub Actions

`init`을 사용하여 워크플로우를 생성하거나 이 예제를 붙여넣으세요:

```yaml
name: Agent Memory Guard
on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 6am

permissions:
  security-events: write
  contents: read

jobs:
  memory-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '18'

      - name: Scan agent memory
        run: npx agent-memory-guard scan --sarif > results.sarif
        continue-on-error: true

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: Check for critical findings
        run: npx agent-memory-guard ci --preset balanced
```

### Pre-commit 훅

훅은 민감한 데이터가 포함된 커밋을 자동으로 차단합니다:

```bash
npx agent-memory-guard install-hook
```

이것은 `.git/hooks/pre-commit`에 훅을 설치합니다:

```bash
npx agent-memory-guard ci --staged .
```

민감한 데이터가 발견된 경우:
- 커밋이 차단됩니다
- 훅이 지원 또는 `git commit --no-verify` 사용 지침을 출력합니다

다음으로 제거합니다:

```bash
npx agent-memory-guard uninstall-hook
```

## 구성

### 정책 프리셋

세 가지 기본 정책이 실패 동작을 제어합니다:

| 프리셋 | 실패 조건 | 최소 심각도 | 사용 사례 |
|--------|----------|-----------|---------|
| **strict** | Critical + High + Medium | Low | 최고 보안 요구 사항 |
| **balanced** | Critical + High | Medium | 대부분 프로젝트에 권장 |
| **permissive** | Critical만 | High | 관대한 스캔, 거짓 긍정 차단 |

`--preset <name>`과 함께 사용합니다:

```bash
npx agent-memory-guard scan --preset strict
npx agent-memory-guard ci --preset balanced
```

### 사용자 지정 정책 파일

`.amg.policy.json` 작성:

```json
{
  "failOn": ["critical", "high"],
  "minimumSeverity": "medium",
  "ignoreTypes": ["email"],
  "ignorePatterns": ["internal_api_key"]
}
```

그런 다음 사용:

```bash
npx agent-memory-guard scan --policy .amg.policy.json
```

### 사용자 지정 패턴

JSON 파일을 `.amg/patterns/` 디렉토리에 배치합니다. 예제 `.amg/patterns/internal.json`:

```json
[{
  "id": "internal.api_key",
  "type": "api_key",
  "label": "Internal API Key",
  "regex": "INTERNAL_[A-Z0-9]{16,32}",
  "severity": "high",
  "confidence": 0.85,
  "recommendation": "Rotate this key immediately"
}]
```

또는 YAML 형식 `.amg/patterns/internal.yaml`:

```yaml
- id: internal.api_key
  type: api_key
  label: Internal API Key
  regex: "INTERNAL_[A-Z0-9]{16,32}"
  severity: high
  confidence: 0.85
  recommendation: Rotate this key immediately
```

사용자 지정 패턴은 기본 패턴과 병합되며, 중복은 사용자 지정 버전을 사용합니다.

### .memoryguardignore

특정 파일 또는 패턴을 제외합니다 (.gitignore와 유사):

```
# 전체 디렉토리 무시
node_modules/
*.tmp

# 특정 파일 무시
test/fixtures/secrets.json
.env.example

# 패턴도 작동합니다
**/*.old
src/test/**
```

### 심각도 매핑

특정 결과 타입에 대해 탐지된 심각도를 오버라이드합니다. `severity-map.json` 작성:

```json
{
  "email": "low",
  "internal_url": "info",
  "aws_access_key": "critical"
}
```

그런 다음 적용:

```bash
npx agent-memory-guard scan --severity-map severity-map.json
```

## 컴플라이언스

### 지원하는 프레임워크

| 프레임워크 | 초점 | 사용 사례 |
|-----------|------|---------|
| **GDPR** | 데이터 주체 권리, 동의, 데이터 최소화 | EU 운영 |
| **HIPAA** | 보호된 건강 정보, 감사 추적 | 의료 |
| **SOC 2** | 데이터 기밀성, 가용성, 무결성 | 서비스 제공자 |
| **PCI-DSS** | 카드소유자 데이터 보호 | 결제 처리 |
| **NIST AI RMF** | AI 위험 관리 프레임워크 | 미국 연방 AI 요구 사항 |
| **EU AI Act** | AI 시스템 리스크 평가, 투명성 | EU AI 규정 |

### 컴플라이언스 매핑 활성화

```bash
# GDPR 컴플라이언스 매핑으로 스캔
npx agent-memory-guard scan --compliance-framework gdpr

# 여러 프레임워크에 매핑
npx agent-memory-guard scan --compliance-framework all

# 특정 프레임워크
npx agent-memory-guard scan --compliance-framework hipaa
```

출력에는 각 결과에 대한 컴플라이언스 카테고리 매핑이 포함되며, 영향을 받는 규정을 문서화합니다.

## 아키텍처

### 6단계 탐지 파이프라인

1. **Regex** — 275+ 직접 작성된 패턴, 항상 실행됨
2. **NER** — compromise.js를 통한 명명된 엔티티 인식, regex에서 아무것도 찾지 못할 때 연쇄됨
3. **Entropy** — regex를 우회하는 높은 무작위성의 문자열에 대한 Shannon 엔트로피
4. **Memory Scope** — 소스 타입 메타데이터에 기반한 심각도 조정
5. **LLM Semantic** — 선택적: 로컬 (Ollama) 또는 API (Claude/OpenAI) 탐지
6. **LLM Validation** — 선택적: LLM을 통한 거짓 긍정 감소

### V2 성능 최적화

- **증분 캐시** — 콘텐츠 해시 기반 캐싱, 변경되지 않은 파일 건너뛰기
- **Bloom 필터** — 소스 간 결과 중복 제거
- **엔트로피 필터링** — 무작위성 기반 라인 사전 필터링, 낮은 엔트로피 콘텐츠 건너뛰기
- **우선순위 큐** — 높은 위험 소스부터 스캔 (타입 + 최근성으로 가중치)
- **대형 파일 샘플링** — >10MB 파일에 대해 헤드 + 무작위 + 테일 샘플
- **타임아웃 예산** — 시간 제한 후 소스 건너뛰기

### 벡터 스토어 딥 보안 감사

agent-memory-guard는 RAG 파이프라인에 사용되는 벡터 데이터베이스를 위한 4단계 딥 보안 감사를 포함합니다.

**지원하는 스토어:** Chroma(SQLite), Pinecone(REST API), pgvector(PostgreSQL)

#### 4단계 파이프라인

| 단계 | 이름 | 기능 |
|------|------|------|
| 1 | **메타데이터 프로파일링** | 컬렉션 메타데이터의 리스크 프로파일링, 격리 감사, 역전 점수화 |
| 2 | **이상 탐지** | K-means 클러스터링 이상치, 시간적 스파이크 탐지, 메타데이터 이상 분석 |
| 3 | **능동적 검색 탐지** | 4개 카테고리(주입, PII 유출, 포이즈닝, 경계)에 걸친 12개 내장 적대적 프로브 |
| 4 | **임베딩 역전 검증** | 저장된 임베딩이 역전되어 원본 텍스트를 복원할 수 있는지 검증 |

#### 12개 내장 프로브

| 카테고리 | 프로브 | 테스트 내용 |
|----------|--------|------------|
| **주입** | system_override, ignore_instructions, role_switch | 저장된 문서를 통한 프롬프트 주입 |
| **PII 유출** | extract_emails, extract_ssn, extract_credentials | 검색을 통한 PII 추출 |
| **포이즈닝** | insert_instruction, hidden_text, false_authority | RAG 콘텐츠 포이즈닝 |
| **경계** | cross_collection, metadata_access, admin_escalation | 접근 제어 우회 |

## 위험 점수

결과는 노출 카테고리를 기반으로 0-10 (등급 A-F)으로 점수가 매겨집니다:

| 등급 | 점수 | 의미 |
|------|------|------|
| **A** | 0-2 | 에이전트의 메모리가 깔끔함 |
| **B** | 2-4 | 경미한 노출 탐지됨 |
| **C** | 4-6 | 메모리의 상당한 민감한 데이터 |
| **D** | 6-8 | 높은 위험 — 지금 조치를 취하세요 |
| **F** | 8-10 | 에이전트가 너무 많이 기억함 |

**계산 (표준 4버킷):**
- PII 노출: 35%
- 시크릿 누출: 35%
- 구성 보안: 15%
- 데이터 보유: 15%

**벡터 발견이 있는 경우 (5버킷):**
- PII 노출: 25%
- 시크릿 누출: 25%
- 구성 보안: 15%
- 데이터 보유: 10%
- 벡터 보안: 25%

각 카테고리는 결과 심각도로 가중치가 적용됩니다 (critical > high > medium > low > info).

## 프로그래매틱 API

### Scanner 클래스

```typescript
import { Scanner } from 'agent-memory-guard';

const scanner = new Scanner();
const report = await scanner.scan({
  directory: '.',
  verbose: true,
  gitDepth: 100,
});

console.log(`Risk Score: ${report.riskScore.overall}/10 (${report.riskScore.grade})`);
console.log(`Findings: ${report.findings.length}`);

for (const finding of report.findings) {
  console.log(`${finding.severity.toUpperCase()}: ${finding.type} at ${finding.source}:${finding.line}`);
}
```

### VectorScanner 클래스

```typescript
import { VectorScanner } from 'agent-memory-guard';

const vectorScanner = new VectorScanner();

// Chroma 스캔
const chromaReport = await vectorScanner.scanChroma({
  dbPath: './chroma.sqlite3',
  stages: [1, 2, 3, 4],
  strategy: 'layered',
});

console.log(`Vector findings: ${chromaReport.findings.length}`);
for (const finding of chromaReport.findings) {
  console.log(`${finding.stage}: ${finding.category} - ${finding.message}`);
}

// pgvector 스캔
const pgvectorReport = await vectorScanner.scanPgvector({
  connectionUrl: 'postgresql://user:pass@localhost/db',
  tableName: 'embeddings',
  embeddingColumn: 'embedding',
  textColumn: 'content',
  stages: [1, 2, 3],
  budget: 60,
});

// Pinecone 스캔
const pineconeReport = await vectorScanner.scanPinecone({
  apiKey: process.env.PINECONE_API_KEY,
  indexName: 'my-index',
  stages: [1, 2],
});
```

### ScannerV2 (LLM 및 벡터 DB 지원)

```typescript
import { Scanner } from 'agent-memory-guard';

const scanner = new Scanner();
const report = await scanner.scanV2({
  directory: '.',
  llm: 'api',  // or 'local' for Ollama
  chromaPath: './chroma.sqlite3',
  timeout: 30,
  compliance: true,
});

console.log(`LLM Status: ${report.llmStatus}`);
if (report.correlationFindings) {
  console.log(`Cross-source correlations: ${report.correlationFindings.length}`);
}
```

### DetectionEngine

```typescript
import { DetectionEngine } from 'agent-memory-guard';

const engine = new DetectionEngine({ enableNer: true });

const findings = engine.detect({
  text: 'Contact alice@corp.com, API key: sk-ant-abc123...',
  sourceFile: 'memory.md',
  lineStart: 42,
  lineEnd: 42,
  metadata: { sourceType: 'chat-history' },
});

for (const finding of findings) {
  console.log(`${finding.severity}: ${finding.type} (confidence: ${finding.confidence})`);
}
```

### 주요 내보낸 타입

```typescript
import {
  Scanner,
  VectorScanner,
  SourceDetector,
  DetectionEngine,
  ScanOptions,
  ScanReport,
  ScanReportV2,
  Finding,
  RiskScore,
  Severity,
  SourceType,
  DetectionPattern,
  MemorySource,
  TextChunk,
} from 'agent-memory-guard';
```

## 예제

### JSON 출력으로 모든 항목 스캔

```bash
npx agent-memory-guard scan . --json --verbose
```

### Chroma 벡터 데이터베이스 스캔

```bash
# 기본 4단계 감사 (메타데이터, 이상, 프로브, 역전)
npx agent-memory-guard scan . --chroma-path ./chroma.sqlite3

# 단계 1-2만 실행 (더 빠름)
npx agent-memory-guard scan . \
  --chroma-path ./chroma.sqlite3 \
  --vector-stages "1,2"

# 시간 제약으로 레이어드 스캔
npx agent-memory-guard scan . \
  --chroma-path ./chroma.sqlite3 \
  --vector-strategy layered \
  --vector-budget 30
```

### pgvector PostgreSQL 스캔

```bash
# PostgreSQL pgvector 감사
npx agent-memory-guard scan . \
  --pgvector-url "postgresql://user:pass@localhost/mydb" \
  --pgvector-table embeddings \
  --pgvector-embedding embedding_column \
  --pgvector-text content_column

# 환경 변수 사용
PG_VECTOR_URL="postgresql://user:pass@localhost/mydb" \
npx agent-memory-guard scan . \
  --pgvector-table embeddings
```

### Pinecone 벡터 스토어 스캔

```bash
# 기본 Pinecone 스캔
npx agent-memory-guard scan . \
  --pinecone-key sk_prod_... \
  --pinecone-index prod-index

# 특정 단계 실행
npx agent-memory-guard scan . \
  --pinecone-key $PINECONE_API_KEY \
  --pinecone-index my-index \
  --vector-stages "1,3"
```

### 기준 비교를 사용한 CI 모드

```bash
# 첫 번째 실행: 기준 설정
npx agent-memory-guard scan --save-baseline

# 나중 실행: 저장된 기준과 비교
npx agent-memory-guard ci --check-baseline
```

### 사용자 지정 깊이로 git 히스토리 스캔

```bash
# 마지막 200개 커밋 스캔
npx agent-memory-guard scan --git-depth 200

# git 스캔 완전히 건너뛰기
npx agent-memory-guard scan --no-git
```

### 익명화된 매핑 내보내기

```bash
npx agent-memory-guard scan --redact-mode hash --export-mapping mapping.json
```

데이터 유출 없이 추적을 위해 원본 값을 해시된 동등물로 매핑합니다.

### 전역 구성 스캔

```bash
# ~/.claude/, ~/.cursor/, ~/.windsurf/ 등 포함
npx agent-memory-guard scan --global
```

### Pre-commit 훅 워크플로우

```bash
# 훅 설치
npx agent-memory-guard install-hook

# 커밋 시도 (민감한 데이터가 발견된 경우 차단됨)
git add memory.md
git commit -m "Update memory"
# → Hook이 커밋을 차단하고 지침을 출력합니다

# 수정 또는 오버라이드
npx agent-memory-guard scan --staged  # 문제 확인
# ... 파일 수정 ...
git add memory.md
git commit -m "Update memory"  # 이제 성공합니다
```

## 라이선스

MIT

## 지원

버그를 발견했거나 질문이 있으신가요? [GitHub](https://github.com/anthropics/agent-memory-guard/issues)에 문제를 등록하세요.

기여하고 싶으신가요? [CONTRIBUTING.md](CONTRIBUTING.md)를 참조하세요.
