<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# baseline

## Purpose

Baseline management for tracking finding changes over time. Saves current findings as a baseline and compares future scans against it to identify new, resolved, and unchanged findings.

## Key Files

| File | Description |
|------|-------------|
| `manager.ts` | `BaselineManager` — save/load/compare findings; tracks status and firstSeen dates in `.amg/baseline.json` |

## For AI Agents

### Working In This Directory

- `--save-baseline` stores findings with firstSeen timestamp
- `--check-baseline` returns new/resolved/unchanged counts
- Baseline file lives at `<project>/.amg/baseline.json`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
