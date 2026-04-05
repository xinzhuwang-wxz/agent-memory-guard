<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-06 | Updated: 2026-04-06 -->

# inversion

## Purpose

Embedding inversion verification for Stage 4 of the vector security audit. Assesses whether stored embedding vectors can be reversed to reconstruct sensitive text. Operates in two modes: cross-similarity analysis (offline) and probe phrase comparison (requires embedding endpoint).

## Key Files

| File | Description |
|------|-------------|
| `verifier.ts` | `InversionVerifier` — samples embeddings, compares against sensitive probe phrases via cosine similarity, produces `InversionReport` with risk level and matched categories |
| `cosine.ts` | `cosineSimilarity()` — dot-product based vector similarity |
| `probe-library.ts` | `sensitiveProbes` — library of sensitive phrases (PII, credentials, medical, financial) grouped by category for inversion testing |
| `provider.ts` | `ExternalInversionProvider` — interface placeholder for third-party inversion services (e.g., vec2text) |

## For AI Agents

### Working In This Directory

- Without `--embedding-endpoint`, the verifier does cross-similarity analysis only (checking if stored vectors are suspiciously similar to each other) and returns a report recommending the endpoint flag
- With an embedding endpoint, probe phrases are embedded and compared against stored vectors
- Similarity threshold defaults to 0.85; matches above this trigger `inversion_match` findings
- Tests are in `test/unit/vector/inversion-verifier.test.ts` and `test/unit/vector/cosine.test.ts`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
