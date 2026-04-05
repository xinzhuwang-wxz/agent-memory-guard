<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-06 | Updated: 2026-04-06 -->

# utils

## Purpose

Shared utility classes used across modules.

## Key Files

| File | Description |
|------|-------------|
| `id-generator.ts` | `FindingIdGenerator` — sequential ID generator with configurable prefix (e.g., `vec-anomaly-1`, `vec-probe-2`). Used by vector converters for deterministic finding IDs. |

## For AI Agents

### Working In This Directory

- Prefer `createConverters()` in `vector/converters.ts` which creates per-scan generator instances, avoiding module-level mutable state

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
