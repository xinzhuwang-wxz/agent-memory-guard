<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# generators

## Purpose

Bill of Materials generators for software dependencies (SBOM) and agent configurations (ABOM).

## Key Files

| File | Description |
|------|-------------|
| `sbom.ts` | `generateSBOM()` — parses package.json, requirements.txt, Cargo.toml, go.mod, Gemfile for dependency inventory |
| `abom.ts` | `generateABOM()` — inventories MCP servers, tools, models, and permissions from agent config files |

## For AI Agents

### Working In This Directory

- SBOM supports npm, pip, cargo, go, and ruby ecosystems
- ABOM reads Claude/Cursor/VS Code agent configuration formats
- Both generators return structured arrays suitable for JSON or terminal output

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
