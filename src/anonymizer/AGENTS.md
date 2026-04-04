<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# anonymizer

## Purpose

Value anonymization strategies for scan output. Supports three modes: redact (mask with type label), replace (deterministic type+hash), and hash (SHA-256).

## Key Files

| File | Description |
|------|-------------|
| `strategies.ts` | `anonymize()` function implementing redact, replace, and hash modes |
| `mapping.ts` | `buildMapping()` — creates bidirectional original-to-anonymized value mapping for audit trails |

## For AI Agents

### Working In This Directory

- Used by reporters and the `--export-mapping` CLI flag
- Modes: `redact` = `[REDACTED_TYPE]`, `replace` = `[TYPE_HASH]`, `hash` = SHA-256

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
