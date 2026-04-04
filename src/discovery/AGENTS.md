<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# discovery

## Purpose

Source discovery layer that finds agent memory files, resolves OS-specific agent paths, detects CI environments, and applies ignore rules.

## Key Files

| File | Description |
|------|-------------|
| `source-detector.ts` | `SourceDetector` class — orchestrates all source adapters in parallel, deduplicates by path |
| `agent-paths.ts` | OS-specific global agent paths (~/.claude, ~/.cursor, ~/Library/Application Support, %APPDATA%) |
| `client-detector.ts` | Detects installed agent clients (Claude Code, Cursor, VS Code, Windsurf, Aider, Codex, Gemini) |
| `ci-detector.ts` | Detects CI environment (GitHub Actions, GitLab CI, Jenkins, CircleCI, Travis) |
| `ignore.ts` | `.memoryguardignore` parser — glob patterns and exact path matching |

## For AI Agents

### Working In This Directory

- `SourceDetector` is the main entry point called by `Scanner`
- It runs all source adapters from `../sources/` in parallel via `Promise.all`
- `ignore.ts` filters are applied after discovery

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
