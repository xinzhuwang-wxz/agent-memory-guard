<!-- Generated: 2026-04-05 | Updated: 2026-04-06 -->

# agent-memory-guard

## Purpose

CLI tool and library that scans AI agent memory (Claude, Cursor, Copilot, etc.) for PII, secrets, and sensitive data. Provides regex, NER, entropy, and optional LLM-based detection across agent configs, chat histories, tool logs, MCP configs, git history, Docker files, and vector databases. Includes a 4-stage vector store deep security audit (metadata profiling, content scan, active retrieval probing, embedding inversion verification) for Chroma, Pinecone, and pgvector. Outputs terminal, JSON, SARIF, HTML, and compliance reports.

## Key Files

| File | Description |
|------|-------------|
| `package.json` | Project manifest — dependencies, scripts (`build`, `test`, `lint`), bin entries (`amg`, `agent-memory-guard`) |
| `tsconfig.json` | TypeScript strict config |
| `tsup.config.ts` | Build config — ESM output, code splitting, sourcemaps |
| `vitest.config.ts` | Test runner config |

## Subdirectories

| Directory | Purpose |
|-----------|---------|
| `src/` | Application source code — CLI, scanner, detectors, sources, reporters (see `src/AGENTS.md`) |
| `test/` | Unit tests, integration tests, and fixtures (see `test/AGENTS.md`) |
| `patterns/` | Built-in detection pattern files |
| `examples/` | Example custom pattern configs (nextjs.json, django.json) |
| `dist/` | Build output (generated, do not edit) |
| `_ref/` | Reference projects for testing (agent-scan, ship-safe, presidio, etc.) |

## For AI Agents

### Working In This Directory

- Run `npm run build` after modifying any `src/` file — the CLI runs from `dist/cli.js`
- Run `npm test` to execute the full test suite (vitest)
- The CLI entry point is `src/cli.ts`; the library entry point is `src/index.ts`
- All source is ESM (`"type": "module"` in package.json)

### Architecture Overview

```
cli.ts → scanner.ts (orchestrator)
  ├→ discovery/source-detector.ts → sources/*
  ├→ detectors/index.ts (DetectionEngine)
  │   ├→ regex-detector → patterns/*
  │   ├→ ner-detector (compromise NLP)
  │   ├→ entropy-detector
  │   ├→ memory-scope
  │   └→ llm/detector (optional)
  ├→ vector/scanner.ts (VectorScanner — 4-stage pipeline)
  │   ├→ Stage 1: risk-profiler, isolation-auditor, inversion-scorer
  │   ├→ Stage 2: anomaly-detector (k-means, temporal, metadata)
  │   ├→ Stage 3: probes/probe-runner → probe-evaluator (12 built-in probes)
  │   └→ Stage 4: inversion/verifier (embedding inversion)
  ├→ confidence-adjuster
  ├→ policy/engine
  ├→ baseline/manager
  ├→ compliance/mapper
  └→ correlation/analyzer
         ↓
      reporters/ (json, html, sarif, terminal, compliance)
```

### Detection Pipeline (6 Layers)

1. **Regex** — Pattern matching with validators (Luhn, IBAN, etc.)
2. **NER** — Person/org/place extraction via compromise (cascading)
3. **Entropy** — Shannon entropy for high-entropy tokens
4. **Memory Scope** — Severity adjustment by file type
5. **LLM Semantic** — Optional deep analysis (Claude/OpenAI/Ollama)
6. **LLM Validation** — Optional false-positive reduction

### Testing Requirements

- `npm test` — all unit + integration tests
- `npm run lint` — TypeScript type checking

### CLI Commands

| Command | Purpose |
|---------|---------|
| `amg scan [dir]` | Scan for sensitive data (25+ flags) |
| `amg ci [dir]` | Minimal CI output with exit codes |
| `amg list-sources [dir]` | Show discovered memory sources |
| `amg init` | Generate config files (.policy, .ignore, GitHub Actions) |
| `amg install-hook` / `uninstall-hook` | Git pre-commit hook management |
| `amg sbom [dir]` | Software Bill of Materials |
| `amg abom [dir]` | Agent Bill of Materials |
| `amg clients` | Detect installed AI agent clients |

## Dependencies

### External

- `commander` — CLI framework
- `compromise` — NLP library for NER
- `chalk` — Terminal colors
- `ora` — Spinners
- `glob` — File pattern matching
- `better-sqlite3` — Chroma SQLite adapter (optional)
- `pg` — PostgreSQL pgvector adapter (optional)

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
