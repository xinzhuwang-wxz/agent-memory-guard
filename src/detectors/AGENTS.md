<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# detectors

## Purpose

6-layer detection pipeline that analyzes text chunks from memory sources to find PII, secrets, and security issues. Layers cascade: regex first, then NER fills gaps, entropy catches remaining high-entropy tokens, memory-scope adjusts severity, and optional LLM layers add semantic analysis.

## Key Files

| File | Description |
|------|-------------|
| `index.ts` | `DetectionEngine` class — orchestrates all detection layers in sequence |
| `regex-detector.ts` | Layer 1: pattern-based detection using pre-compiled regexes with validators (Luhn, IBAN) |
| `ner-detector.ts` | Layer 2: NLP-based person/org/place extraction via compromise library (cascading) |
| `entropy-detector.ts` | Layer 3: Shannon entropy analysis for high-entropy tokens (20+ chars) |
| `memory-scope.ts` | Layer 4: adjusts severity based on memory scope (project vs user vs global) |
| `confidence-adjuster.ts` | Post-processing: demotes placeholders/test-file findings, boosts overlapping detections |
| `tool-risk.ts` | MCP tool risk classification: destructive, file_write, network_sink, code_exec |
| `trigger-analyzer.ts` | Hook security analysis: broad PreToolUse, output modification, network exfiltration |
| `cross-skill.ts` | Cross-tool risk correlation: data-flow chains (file-read to network-write = exfil) |
| `custom-loader.ts` | Loads custom JSON/YAML patterns from `.amg/patterns/` with ReDoS safety validation |
| `utils.ts` | Helpers: `redact()`, `luhnCheck()`, `ibanCheck()`, `extractContext()` |

## Subdirectories

| Directory | Purpose |
|-----------|---------|
| `patterns/` | Detection pattern definitions organized by category (see `patterns/AGENTS.md`) |
| `llm/` | Optional LLM-based semantic detection and validation (see `llm/AGENTS.md`) |

## For AI Agents

### Working In This Directory

- Detection layers run in order: regex -> NER -> entropy -> memory-scope -> LLM
- NER is cascading — only runs on chunks where regex found nothing
- Entropy detector skips byte ranges already flagged by regex
- `confidence-adjuster.ts` runs after all layers as post-processing
- All detectors produce `Finding` objects (defined in `../types.ts`)

### Testing Requirements

- Unit tests in `test/unit/detectors/`
- When adding a new detector, register it in `index.ts` DetectionEngine

### Common Patterns

- Detectors receive `TextChunk` and return `Finding[]`
- Confidence scores range 0-1; threshold of 0.3 demotes to `info` severity
- Validators (Luhn, IBAN) raise confidence for confirmed patterns

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
