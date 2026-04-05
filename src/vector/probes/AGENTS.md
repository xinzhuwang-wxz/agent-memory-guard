<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-06 | Updated: 2026-04-06 -->

# probes

## Purpose

Active retrieval probing for Stage 3 of the vector security audit. Sends adversarial queries to vector stores and evaluates whether retrieved content contains injection attacks, PII leakage, poisoned documents, or tenant isolation failures.

## Key Files

| File | Description |
|------|-------------|
| `built-in-probes.ts` | 12 adversarial probe definitions across 4 categories: `injection` (3), `pii_leak` (3), `poisoning` (3), `boundary` (3) |
| `probe-runner.ts` | `ProbeRunner` — executes probes with rate limiting, merges built-in + custom + dynamic probes, handles per-probe failures gracefully |
| `probe-evaluator.ts` | `ProbeEvaluator` — runs retrieved text through `DetectionEngine`, applies category-specific risk assessment (injection/poisoning → critical, pii_leak/boundary → high) |

## For AI Agents

### Working In This Directory

- Each probe is a `ProbeQuery`: `{ id, text, category, description }`
- `ProbeRunner` generates dynamic probes from Stage 2 findings matching `type === 'rag_poisoning'` or `type === 'llm_security'` with pattern prefix `rag-poisoning.`
- Rate limiting defaults to 1 req/sec; set `probeRateLimitMs: 0` in tests to avoid timeouts
- Tests are in `test/unit/vector/probe-runner.test.ts`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
