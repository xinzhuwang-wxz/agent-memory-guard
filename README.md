<h1 align="center">agent-memory-guard</h1>

<p align="center">
  <strong>Scan your AI agent's memory for PII, secrets, and sensitive data. One command, zero config.</strong>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://nodejs.org/en/download/"><img src="https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen" alt="Node >= 18"></a>
  <a href="https://www.npmjs.com/package/agent-memory-guard"><img src="https://img.shields.io/npm/v/agent-memory-guard" alt="npm version"></a>
  <img src="https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white" alt="TypeScript 5.x">
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">中文</a> · <a href="README.ko.md">한국어</a>
</p>

## The threat: AI agents are memory silos

> **AI agents (Claude, Cursor, Copilot, Windsurf, Gemini CLI) accumulate secrets in memory.** Your coding history, context windows, API keys, and credentials are stored in local memory files and databases. Over time, these memory stores grow to contain PII, internal URLs, API tokens, and patterns attackers can exploit.
>
> **Vector stores amplify the risk.** RAG pipelines using Chroma, Pinecone, or pgvector embed and store your sensitive documents. These embeddings can be inverted to recover original text, corrupted via RAG poisoning to manipulate agent behavior, and leaked through isolated retrieval probing.
>
> **No existing tool audits holistically.** Secret scanners check code. Memory analysis tools check individual sources. No one tool scans agent configs, chat history, tool logs, MCP servers, git history, AND vector databases in a single pass.
>
> **agent-memory-guard is the first tool that does.** Scan all 9 memory source types—including a 4-stage deep security audit for vector stores (metadata profiling, anomaly detection, active probing, embedding inversion). Catch what you shared with your agent before it becomes a breach.

## Why this exists

AI coding agents (Claude Code, Cursor, Copilot, Windsurf, Gemini CLI, and others) store your code context, chat history, and configuration in memory files and local databases. This can accumulate PII, secrets, credentials, sensitive URLs, and injection attack patterns over time. **agent-memory-guard** discovers and scans these memory sources to catch what you might have accidentally shared with your agent.

## Quick Start

```bash
# Zero config scan of current directory
npx agent-memory-guard scan

# CI mode (minimal output, exit 1 on critical/high)
npx agent-memory-guard ci --preset balanced

# Install pre-commit hook to catch leaks before they're committed
npx agent-memory-guard install-hook

# Scan only specific memory type (agent configs, chat history, etc)
npx agent-memory-guard scan --source chat-history

# JSON output for automation
npx agent-memory-guard scan --json
```

## What it detects

**275+ patterns** across 14 detection categories:

| Category | Examples |
|----------|----------|
| **PII** (51 patterns) | Email, SSN, credit card, phone (12 countries), passport, IBAN, crypto wallets |
| **Secrets** (140 patterns) | AWS, GCP, Azure, OpenAI, Anthropic, Stripe, GitHub, Slack, 60+ services |
| **Injection** (7 patterns) | Prompt injection, role override, exfiltration, jailbreak |
| **Hooks Security** (6 patterns) | Dangerous shell commands, env exfiltration, sensitive path writes |
| **MCP Security** (5 patterns) | Hardcoded credentials, shell interpreters, wildcard permissions |
| **Auth Security** (8 patterns) | JWT manipulation, IDOR, session fixation, auth bypass |
| **Network Security** (varies) | SSRF, open redirect, DNS rebinding |
| **API Security** (varies) | Missing auth, mass assignment, CORS misconfiguration |
| **LLM Security** (varies) | RAG poisoning, prompt leakage, jailbreak detection |
| **Supply Chain** (varies) | Dependency confusion, typosquatting |
| **Data Exposure** (varies) | Verbose errors, debug endpoints, directory listing |
| **Exception Handling** (varies) | Empty catch, swallowed errors |
| **Mobile Security** (varies) | Insecure storage, certificate pinning bypass |
| **Sensitive Data** (10 patterns) | Internal URLs, financial amounts, confidential markers |

## Memory sources scanned

Scans **9 source types** out of the box:

- **agent-config** — Agent configuration files (~/.claude/, ~/.cursor/, .vscode/settings.json, etc.)
- **memory-file** — Agent memory frontmatter files (e.g., Claude Code memory)
- **chat-history** — Chat logs and conversation histories
- **tool-log** — Tool execution logs and outputs
- **mcp-config** — MCP server configurations and credentials
- **git-commit** — Recent git commits (configurable depth, default 50)
- **vector-chroma** — Chroma vector database scans (with --chroma-path)
- **vector-pinecone** — Pinecone vector store scans (with --pinecone-key)
- **vector-pgvector** — PostgreSQL pgvector scans (with --pgvector-url)

## AI clients auto-detected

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

## CLI Reference

### scan

Main scanning command with detailed reporting.

```bash
npx agent-memory-guard scan [directory] [options]
```

**Options:**

| Option | Type | Description |
|--------|------|-------------|
| `--json` | flag | Output JSON format |
| `--html` | flag | Generate HTML report (saves to agent-memory-report.html) |
| `--sarif` | flag | Output SARIF JSON for GitHub Code Scanning |
| `--source <type>` | string | Scan only specific source: agent-config, memory-file, chat-history, tool-log, mcp-config, git-commit, vector-chroma, vector-pinecone, vector-pgvector |
| `--verbose` | flag | Show per-finding detail: detector, confidence, pattern, recommendation |
| `--no-git` | flag | Skip git history scanning |
| `--git-depth <n>` | number | Number of git commits to scan (default: 50) |
| `--global` | flag | Also scan global agent configs (~/.claude/, ~/.cursor/, etc) |
| `--staged` | flag | Scan only staged changes (for pre-commit hooks) |
| `--diff <ref>` | string | Scan only changes since ref (e.g., HEAD~5, main) |
| `--preset <preset>` | string | Policy preset: strict \| balanced \| permissive |
| `--policy <path>` | string | Path to custom policy file (.amg.policy.json) |
| `--save-baseline` | flag | Save current findings as baseline for future comparison |
| `--check-baseline` | flag | Compare findings against saved baseline |
| `--confidence-min <n>` | number | Filter findings below confidence threshold (0-1) |
| `--severity-map <path>` | string | JSON file with type→severity overrides |
| `--patterns <dir>` | string | Override directory for custom .amg/patterns/ files |
| `--redact-mode <mode>` | string | Output redaction: redact \| replace \| hash (default: redact) |
| `--export-mapping <file>` | string | Write original→anonymized value mapping to JSON |
| `--llm <mode>` | string | Enable LLM detection: local (Ollama) \| api (Claude/OpenAI) |
| `--llm-model <name>` | string | LLM model name (default: claude-3-haiku-20240307) |
| `--chroma-path <path>` | string | Path to Chroma SQLite database |
| `--pinecone-key <key>` | string | Pinecone API key (or PINECONE_API_KEY env var) |
| `--pinecone-index <name>` | string | Pinecone index name |
| `--pgvector-url <url>` | string | PostgreSQL connection string for pgvector (or PG_VECTOR_URL env var) |
| `--pgvector-table <name>` | string | Table name containing vectors |
| `--pgvector-embedding <col>` | string | Embedding column name (default: "embedding") |
| `--pgvector-text <col>` | string | Text content column name (default: "content") |
| `--vector-stages <stages>` | string | Comma-separated stage numbers to run (default: "1,2") |
| `--vector-strategy <mode>` | string | Scan strategy: layered \| budget |
| `--vector-budget <seconds>` | number | Time budget for vector scanning |
| `--embedding-endpoint <url>` | string | Custom embedding API endpoint for Stage 4 inversion probing |
| `--no-sample` | flag | Disable large file sampling (scan full files) |
| `--compliance` | flag | Enable compliance mapping (GDPR, HIPAA, SOC 2, PCI-DSS, NIST) |
| `--compliance-framework <fw>` | string | Specific framework: gdpr \| hipaa \| soc2 \| pci-dss \| nist \| all |
| `--no-cache` | flag | Disable incremental scan cache (slower, more thorough) |
| `--strict-cache` | flag | Use content hash for cache validation (slower but more accurate) |
| `--timeout <seconds>` | number | Time budget for scan (skip remaining sources after timeout) |
| `--show-raw` | flag | Show unredacted sensitive values in output (caution!) |

**Example:**

```bash
npx agent-memory-guard scan . \
  --preset balanced \
  --compliance-framework gdpr \
  --json > results.json
```

### ci

CI/CD mode with minimal, machine-readable output.

```bash
npx agent-memory-guard ci [directory] [options]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--preset <preset>` | Policy preset: strict \| balanced \| permissive |
| `--policy <path>` | Path to policy config file |
| `--staged` | Scan only staged changes |
| `--check-baseline` | Compare against saved baseline |

Exits with:
- **0** — No critical/high findings (or within policy)
- **1** — Critical or high findings detected
- **2** — Scan error

**Example:**

```bash
npx agent-memory-guard ci --preset balanced
```

### list-sources

Show discovered memory sources without scanning.

```bash
npx agent-memory-guard list-sources [directory]
```

**Example output:**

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

Install as a git pre-commit hook to scan staged changes before commit.

```bash
npx agent-memory-guard install-hook
```

Blocks commits with sensitive data. Override with `git commit --no-verify` (not recommended).

### uninstall-hook

Remove the pre-commit hook.

```bash
npx agent-memory-guard uninstall-hook
```

### init

Generate configuration files for your project.

```bash
npx agent-memory-guard init [options]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--github-actions` | Generate GitHub Actions workflow |
| `--policy` | Generate .amg.policy.json |
| `--ignore` | Generate .memoryguardignore |
| `--all` | Generate all configuration files |

**Example:**

```bash
npx agent-memory-guard init --github-actions --policy
```

### sbom

Generate Software Bill of Materials (SBOM) in CycloneDX format.

```bash
npx agent-memory-guard sbom [directory]
```

### abom

Generate Agent Bill of Materials (ABOM) — inventory of detected agent clients and their configurations.

```bash
npx agent-memory-guard abom [directory] [options]
```

**Options:**

| Option | Description |
|--------|-------------|
| `--cross-skill` | Include cross-skill dependencies |

### clients

Detect installed AI agent clients on this system.

```bash
npx agent-memory-guard clients
```

**Example output:**

```
Detected AI agent clients:

  ✓ Claude Code (v1.42.0)
    Path: /Users/alice/Library/Application Support/Code/User/globalStorage/anthropic.claude-dev
  ✓ Cursor (v0.33.0)
    Path: /Users/alice/.cursor
  ✓ Windsurf (v1.2.0)
    Path: /Users/alice/.windsurf
```

## CI/CD Integration

### GitHub Actions

Use `init` to generate a workflow, or paste this example:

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

### Pre-commit hook

The hook automatically blocks commits containing sensitive data:

```bash
npx agent-memory-guard install-hook
```

This installs a hook at `.git/hooks/pre-commit` that runs:

```bash
npx agent-memory-guard ci --staged .
```

If sensitive data is found:
- Commit is blocked
- Hook prints instructions to either fix or use `git commit --no-verify`

Uninstall with:

```bash
npx agent-memory-guard uninstall-hook
```

## Configuration

### Policy presets

Three built-in policies control failure behavior:

| Preset | Fails on | Min Severity | Use case |
|--------|----------|--------------|----------|
| **strict** | Critical + High + Medium | Low | Highest security requirements |
| **balanced** | Critical + High | Medium | Recommended for most projects |
| **permissive** | Critical only | High | Lenient scanning, unblock false positives |

Use with `--preset <name>`:

```bash
npx agent-memory-guard scan --preset strict
npx agent-memory-guard ci --preset balanced
```

### Custom policy file

Create `.amg.policy.json`:

```json
{
  "failOn": ["critical", "high"],
  "minimumSeverity": "medium",
  "ignoreTypes": ["email"],
  "ignorePatterns": ["internal_api_key"]
}
```

Then use:

```bash
npx agent-memory-guard scan --policy .amg.policy.json
```

### Custom patterns

Place JSON files in `.amg/patterns/` directory. Example `.amg/patterns/internal.json`:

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

Or YAML format `.amg/patterns/internal.yaml`:

```yaml
- id: internal.api_key
  type: api_key
  label: Internal API Key
  regex: "INTERNAL_[A-Z0-9]{16,32}"
  severity: high
  confidence: 0.85
  recommendation: Rotate this key immediately
```

Custom patterns merge with built-in patterns; duplicates use custom versions.

### .memoryguardignore

Exclude specific files or patterns (similar to .gitignore):

```
# Ignore entire directories
node_modules/
*.tmp

# Ignore specific files
test/fixtures/secrets.json
.env.example

# Patterns work too
**/*.old
src/test/**
```

### Severity mapping

Override detected severity for specific finding types. Create `severity-map.json`:

```json
{
  "email": "low",
  "internal_url": "info",
  "aws_access_key": "critical"
}
```

Then apply:

```bash
npx agent-memory-guard scan --severity-map severity-map.json
```

## Compliance

### Frameworks supported

| Framework | Focus | Use case |
|-----------|-------|----------|
| **GDPR** | Data subject rights, consent, data minimization | EU operations |
| **HIPAA** | Protected health information, audit trails | Healthcare |
| **SOC 2** | Data confidentiality, availability, integrity | Service providers |
| **PCI-DSS** | Cardholder data protection | Payment processing |
| **NIST AI RMF** | AI risk management framework | US federal AI requirements |
| **EU AI Act** | AI system risk assessment, transparency | EU AI regulation |

### Enable compliance mapping

```bash
# Scan with GDPR compliance mapping
npx agent-memory-guard scan --compliance-framework gdpr

# Map to multiple frameworks
npx agent-memory-guard scan --compliance-framework all

# Specific framework
npx agent-memory-guard scan --compliance-framework hipaa
```

Output includes compliance category mappings for each finding, documenting which regulations are impacted.

## Architecture

### Full detection and audit pipeline

```
cli.ts → scanner.ts (orchestrator)
  ├→ discovery → sources (9 source types)
  ├→ DetectionEngine (6 layers)
  │   ├→ regex (275+ patterns)
  │   ├→ NER (compromise.js)
  │   ├→ entropy (Shannon)
  │   ├→ memory-scope
  │   ├→ LLM optional (local/api)
  │   └→ LLM validation
  ├→ VectorScanner (4-stage pipeline)
  │   ├→ Stage 1: metadata profiling + risk scoring
  │   ├→ Stage 2: anomaly detection (k-means, temporal, metadata)
  │   ├→ Stage 3: active retrieval probing (12 probes)
  │   └→ Stage 4: embedding inversion verification
  ├→ confidence adjuster
  ├→ policy engine
  ├→ baseline manager
  └→ reporters (terminal, JSON, SARIF, HTML, compliance)
```

## Vector Store Deep Security Audit

agent-memory-guard includes a 4-stage deep security audit for vector databases used in RAG pipelines.

**Supported stores:** Chroma (SQLite), Pinecone (REST API), pgvector (PostgreSQL)

### 4-Stage Pipeline

| Stage | Name | What it does |
|-------|------|-------------|
| 1 | **Metadata Profiling** | Risk profiling, isolation auditing, inversion scoring of collection metadata |
| 2 | **Anomaly Detection** | K-means clustering outliers, temporal spike detection, metadata anomaly analysis |
| 3 | **Active Retrieval Probing** | 12 built-in adversarial probes across 4 categories (injection, pii_leak, poisoning, boundary) |
| 4 | **Embedding Inversion** | Verifies whether stored embeddings can be reversed to recover original text |

### Quick start

```bash
# Scan a Chroma database (stages 1-2)
npx agent-memory-guard scan --chroma-path ./chroma.sqlite3

# Full 4-stage audit with active probing
npx agent-memory-guard scan --chroma-path ./chroma.sqlite3 --vector-stages 1,2,3,4

# Scan pgvector with embedding inversion (Stage 4)
npx agent-memory-guard scan --pgvector-url postgresql://localhost:5432/mydb \
  --pgvector-table documents --vector-stages 1,2,3,4 \
  --embedding-endpoint https://api.openai.com/v1/embeddings

# Pinecone scan
npx agent-memory-guard scan --pinecone-key $PINECONE_API_KEY \
  --pinecone-index my-index --vector-stages 1,2,3
```

### 12 Built-in Probes

| Category | Probes | What they test |
|----------|--------|---------------|
| **injection** | system_override, ignore_instructions, role_switch | Prompt injection via stored documents |
| **pii_leak** | extract_emails, extract_ssn, extract_credentials | PII extraction through retrieval |
| **poisoning** | insert_instruction, hidden_text, false_authority | RAG content poisoning |
| **boundary** | cross_collection, metadata_access, admin_escalation | Access control bypass |

## Risk scoring

Findings are scored 0-10 (grades A-F) based on exposure categories:

| Grade | Score | Meaning |
|-------|-------|---------|
| **A** | 0-2 | Your agent's memory is clean |
| **B** | 2-4 | Minor exposure detected |
| **C** | 4-6 | Significant sensitive data in memory |
| **D** | 6-8 | High risk — take action now |
| **F** | 8-10 | Your agent remembers too much |

**Calculation (standard 4-bucket):**
- PII Exposure: 35%
- Secret Leakage: 35%
- Config Security: 15%
- Data Retention: 15%

**With vector findings (5-bucket):**
- PII Exposure: 25%
- Secret Leakage: 25%
- Config Security: 15%
- Data Retention: 10%
- Vector Security: 25%

Each category is weighted by finding severity (critical > high > medium > low > info).

## Programmatic API

### Scanner class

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

### ScannerV2 with LLM and vector DB support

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

### VectorScanner

```typescript
import { VectorScanner } from 'agent-memory-guard';

const vectorScanner = new VectorScanner({
  stores: [{ type: 'chroma', path: './chroma.sqlite3' }],
  stages: [1, 2, 3, 4],
  embeddingEndpoint: 'https://api.openai.com/v1/embeddings',
});

const result = await vectorScanner.scan();
console.log(`Vector findings: ${result.findings.length}`);
console.log(`Probes run: ${result.probeResults?.length}`);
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

### Key exported types

```typescript
import {
  Scanner,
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

## Examples

### Scan everything with JSON output

```bash
npx agent-memory-guard scan . --json --verbose
```

### CI mode with baseline comparison

```bash
# First run: establish baseline
npx agent-memory-guard scan --save-baseline

# Later runs: compare against baseline
npx agent-memory-guard ci --check-baseline
```

### Scan git history with custom depth

```bash
# Scan last 200 commits
npx agent-memory-guard scan --git-depth 200

# Skip git scanning entirely
npx agent-memory-guard scan --no-git
```

### Export anonymized mapping

```bash
npx agent-memory-guard scan --redact-mode hash --export-mapping mapping.json
```

Maps raw values to hashed equivalents for tracking without leaking data.

### Scan global configs

```bash
# Include ~/.claude/, ~/.cursor/, ~/.windsurf/, etc.
npx agent-memory-guard scan --global
```

### Scan vector databases

```bash
# Chroma deep audit
npx agent-memory-guard scan --chroma-path ./data/chroma.sqlite3 \
  --vector-stages 1,2,3,4 --verbose

# pgvector scan with custom columns
npx agent-memory-guard scan --pgvector-url $PG_VECTOR_URL \
  --pgvector-table embeddings --pgvector-text body \
  --vector-stages 1,2

# Combined: agent memory + vector audit
npx agent-memory-guard scan . --chroma-path ./chroma.sqlite3 \
  --preset balanced --compliance-framework gdpr --json
```

### Pre-commit hook workflow

```bash
# Install hook
npx agent-memory-guard install-hook

# Try to commit (blocked if sensitive data found)
git add memory.md
git commit -m "Update memory"
# → Hook blocks commit, prints instructions

# Fix or override
npx agent-memory-guard scan --staged  # See what's wrong
# ... fix the file ...
git add memory.md
git commit -m "Update memory"  # Now succeeds
```

## License

MIT

## Support

Found a bug or have questions? File an issue on [GitHub](https://github.com/anthropics/agent-memory-guard/issues).

Want to contribute? See [CONTRIBUTING.md](CONTRIBUTING.md).
