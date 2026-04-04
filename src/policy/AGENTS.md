<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# policy

## Purpose

Policy engine that determines scan pass/fail based on configurable rules. Includes three presets and supports custom policy files.

## Key Files

| File | Description |
|------|-------------|
| `engine.ts` | `PolicyEngine` — applies rules: minimumSeverity, failOn thresholds, ignoreRules, severityOverrides, requiredDetectors |
| `presets.ts` | Built-in presets: `strict` (fail on any critical), `balanced` (fail on high+), `permissive` (fail on critical only) |

## For AI Agents

### Working In This Directory

- Policy is applied as post-processing in `scanner.ts` after detection
- Custom policies are loaded from `.amg.policy.json`
- The `--preset` CLI flag selects a built-in preset

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
