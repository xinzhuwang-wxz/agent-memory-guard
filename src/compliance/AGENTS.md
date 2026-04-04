<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# compliance

## Purpose

Maps scan findings to regulatory compliance frameworks. Supports GDPR, EU AI Act, HIPAA, SOC2, PCI-DSS, and NIST.

## Key Files

| File | Description |
|------|-------------|
| `mapper.ts` | `mapFindings()` — maps Finding to ComplianceFinding for selected frameworks |
| `gdpr.ts` | GDPR article mapping (Art. 5, 6, 9, 17, 25, 32, 35) based on finding type |
| `eu-ai-act.ts` | EU AI Act risk level mapping (prohibited/high/limited/minimal) |
| `frameworks.ts` | HIPAA, SOC2, PCI-DSS, NIST framework definitions with control IDs and remediation |

## For AI Agents

### Working In This Directory

- `mapper.ts` is the entry point — it delegates to framework-specific mappers
- Each framework file exports mapping functions that classify findings by regulation
- Add new frameworks by creating a new file and registering in `mapper.ts`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
