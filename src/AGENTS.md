<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-06 -->

# src

## Purpose

Application source code for agent-memory-guard. Contains the CLI entry point, scan orchestrator, detection pipeline, memory source adapters, output reporters, and supporting modules (caching, compliance, policy, anonymization).

## Key Files

| File | Description |
|------|-------------|
| `cli.ts` | Commander-based CLI — defines all commands (`scan`, `ci`, `init`, `install-hook`, `sbom`, `abom`, `clients`) |
| `scanner.ts` | `Scanner` class — orchestrates source discovery → detection → post-processing → reporting |
| `types.ts` | Core interfaces: `Finding`, `MemorySource`, `ScanOptions`, `ScanReport`, `RiskScore`, `Severity` |
| `index.ts` | Public API exports for library consumers |
| `scoring.ts` | Risk scoring algorithm — 4-bucket (PII, secrets, config, retention) or 5-bucket when vector findings present (adds vectorSecurity) |
| `constants.ts` | Shared constants: `SEVERITY_WEIGHTS`, `SECRET_TYPES`, `PII_TYPES`, `CONFIG_TYPES`, `VECTOR_SECURITY_TYPES` |
| `version.ts` | Reads version from package.json (works in dev and built contexts) |
| `hook-constants.ts` | Pre-commit hook shell script template and marker comments |

## Subdirectories

| Directory | Purpose |
|-----------|---------|
| `detectors/` | 6-layer detection pipeline: regex, NER, entropy, memory-scope, LLM (see `detectors/AGENTS.md`) |
| `sources/` | Memory source adapters: agent configs, chat history, MCP, git, Docker, vector DBs (see `sources/AGENTS.md`) |
| `discovery/` | Source discovery, agent path resolution, CI detection, ignore rules (see `discovery/AGENTS.md`) |
| `reporters/` | Output formatters: terminal, JSON, SARIF, HTML, compliance (see `reporters/AGENTS.md`) |
| `anonymizer/` | Value redaction/replacement/hashing strategies (see `anonymizer/AGENTS.md`) |
| `baseline/` | Baseline save/load/compare for tracking finding changes (see `baseline/AGENTS.md`) |
| `cache/` | Incremental scan cache by file mtime or content hash (see `cache/AGENTS.md`) |
| `compliance/` | GDPR, EU AI Act, HIPAA, SOC2, PCI-DSS, NIST mapping (see `compliance/AGENTS.md`) |
| `correlation/` | Cross-source finding correlation rules (see `correlation/AGENTS.md`) |
| `filters/` | Entropy filter, bloom dedup, large-file sampling, priority queue (see `filters/AGENTS.md`) |
| `generators/` | SBOM and ABOM generators (see `generators/AGENTS.md`) |
| `policy/` | Policy engine and presets (strict/balanced/permissive) (see `policy/AGENTS.md`) |
| `templates/` | GitHub Actions workflow template (see `templates/AGENTS.md`) |
| `vector/` | 4-stage vector store security audit: adapters, scanner, probes, anomaly detection, inversion (see `vector/AGENTS.md`) |
| `utils/` | Shared utilities: ID generator (see `utils/AGENTS.md`) |

## For AI Agents

### Working In This Directory

- All files are TypeScript ESM (`.ts` with `.js` import extensions in built output)
- The scan pipeline flows: `cli.ts` → `scanner.ts` → sources → detectors → vector/scanner (optional) → post-processing → reporters
- `types.ts` is the shared type foundation — read it first to understand the domain model
- After changes, run `npm run build` then test with `node dist/cli.js scan`

### Common Patterns

- Async generators (`AsyncGenerator<TextChunk>`) for memory-efficient source scanning
- Dynamic imports (`await import(...)`) for code splitting in CLI commands
- Post-processing pipeline in scanner.ts: confidence adjustment → baseline → policy → compliance

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
