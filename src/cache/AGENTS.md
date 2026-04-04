<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# cache

## Purpose

Incremental scan cache that skips unchanged files. Uses file mtime+size by default, or strict content hashing for accuracy.

## Key Files

| File | Description |
|------|-------------|
| `scan-cache.ts` | `ScanCache` — LRU cache stored in `.amg/scan-cache.json`; validates by mtime+size or content hash |
| `hash.ts` | File hashing utilities for strict cache mode |

## For AI Agents

### Working In This Directory

- Cache is stored at `<project>/.amg/scan-cache.json`
- `--no-cache` disables caching; `--strict-cache` uses content hash instead of mtime

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
