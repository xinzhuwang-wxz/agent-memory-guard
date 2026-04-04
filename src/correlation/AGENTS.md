<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# correlation

## Purpose

Cross-source finding correlation that detects patterns across multiple memory sources (e.g., same secret appearing in two different files = confirmed leak).

## Key Files

| File | Description |
|------|-------------|
| `analyzer.ts` | `CrossSourceAnalyzerImpl` — finds correlations between findings across sources |
| `rules.ts` | Rule-based correlation logic (same value in multiple sources, PII + secret co-occurrence) |

## For AI Agents

### Working In This Directory

- Correlation runs after all sources are scanned and findings are collected
- Rules are defined declaratively in `rules.ts`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
