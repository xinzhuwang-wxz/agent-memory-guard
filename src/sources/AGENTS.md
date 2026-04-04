<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# sources

## Purpose

Memory source adapters that discover and read AI agent data. Each adapter yields `TextChunk` async generators for memory-efficient scanning. Covers agent configs, chat histories, tool logs, MCP configs, git history, Docker files, skills, and vector databases.

## Key Files

| File | Description |
|------|-------------|
| `base.ts` | Shared utilities: `readFileIfExists()`, `textToChunks()`, `extractStrings()`, `yieldChunks()` |
| `agent-config.ts` | Discovers CLAUDE.md, .cursorrules, AGENTS.md, .continue/config.json |
| `chat-history.ts` | Scans chat logs (JSON/JSONL/MD) in logs/, conversations/, .claude/ with paste store expansion |
| `memory-file.ts` | Scans .claude/memory/ and ~/.claude/ memory files with frontmatter parsing |
| `tool-log.ts` | Finds tool call logs in tool-logs/, logs/ directories (JSONL format) |
| `mcp-config.ts` | Parses .claude/settings.json for MCP server credentials; applies tool-risk classification |
| `generic-file.ts` | Glob-based fallback scanner for JSON/JSONL/MD files |
| `git-scanner.ts` | Git history scanner — extracts added lines from last N commits |
| `staged-scanner.ts` | Scans git staged changes only (for pre-commit hooks) |
| `docker-scanner.ts` | Extracts ENV/ARG/RUN from Dockerfiles, scans docker-compose and .env files |
| `vector-chroma.ts` | Reads Chroma SQLite vector DB; extracts readable strings |
| `vector-pinecone.ts` | Queries Pinecone API for vector embeddings and metadata |
| `skill-inspector.ts` | Discovers skill definitions with YAML frontmatter; flags dangerous tools (Bash, WebFetch) |
| `git-utils.ts` | Git command helpers used by git-scanner and staged-scanner |
| `history-expander.ts` | Expands paste store references in chat histories |

## For AI Agents

### Working In This Directory

- All source adapters export functions that return `MemorySource[]`
- `MemorySource.scan()` is an `AsyncGenerator<TextChunk>` for streaming
- `SourceDetector` in `../discovery/source-detector.ts` orchestrates all adapters in parallel
- When adding a new source type, add it to `SourceDetector` and update `SourceType` in `../types.ts`

### Testing Requirements

- Unit tests in `test/unit/sources/`
- Fixtures in `test/fixtures/` (agent-configs, mcp-configs, chat-history, etc.)

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
