<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# filters

## Purpose

Pre-processing and optimization filters for large-scale scanning. Includes entropy-based line filtering, bloom filter deduplication, large-file sampling, and source prioritization with timeout management.

## Key Files

| File | Description |
|------|-------------|
| `entropy-filter.ts` | Line-level entropy filtering; preserves secret-hint keywords (password=, key=) |
| `bloom.ts` | Bloom filter with exact-match confirmation for finding deduplication (ephemeral per-scan) |
| `sampler.ts` | Large file sampling (>1MB): head + tail + deterministic middle samples |
| `priority-queue.ts` | Source prioritization and timeout management for resource-constrained scans |

## For AI Agents

### Working In This Directory

- Filters are applied during scanning, before detection
- `--no-sample` disables large file sampling
- `--timeout` activates the priority queue for time-bounded scans

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
