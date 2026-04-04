<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# reporters

## Purpose

Output formatters that render scan results into various formats for humans and machines.

## Key Files

| File | Description |
|------|-------------|
| `terminal.ts` | CLI table output with chalk colors, severity icons, summary statistics |
| `json.ts` | JSON report with optional anonymization (redact/replace/hash modes) |
| `html.ts` | Interactive HTML report with severity colors, grade visualization, expandable findings |
| `sarif.ts` | SARIF 2.1.0 format for GitHub Code Scanning with stable fingerprints |
| `compliance.ts` | Compliance framework report (GDPR, EU AI Act, HIPAA, SOC2, PCI-DSS, NIST) |

## For AI Agents

### Working In This Directory

- All reporters take a `ScanReport` and return a string (except HTML which writes a file)
- SARIF output must remain valid per the SARIF 2.1.0 schema
- JSON and SARIF outputs suppress the spinner to keep stdout clean

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
