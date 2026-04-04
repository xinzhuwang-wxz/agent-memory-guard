<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-05 -->

# llm

## Purpose

Optional LLM-based detection layers (5 and 6 of the pipeline). Adds semantic analysis for detecting business-sensitive content and validates/reduces false positives from earlier layers. Supports Claude/OpenAI API and local Ollama backends.

## Key Files

| File | Description |
|------|-------------|
| `detector.ts` | LLM detector orchestrator — Layer 5 (semantic detection) and Layer 6 (false positive validation) |
| `batcher.ts` | Batches text chunks for efficient LLM processing (configurable batch size) |
| `provider.ts` | Abstract `LLMProvider` interface for backend implementations |
| `api-provider.ts` | Claude/OpenAI API implementation of LLMProvider |
| `ollama-provider.ts` | Local Ollama backend for offline/private LLM detection |

## For AI Agents

### Working In This Directory

- LLM detection is opt-in via `--llm local` (Ollama) or `--llm api` (Claude/OpenAI)
- `provider.ts` defines the interface; add new backends by implementing `LLMProvider`
- The batcher groups chunks to minimize API calls
- Results feed back into the Finding pipeline with adjusted confidence scores

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
