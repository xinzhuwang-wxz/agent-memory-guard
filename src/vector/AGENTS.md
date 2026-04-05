<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-06 | Updated: 2026-04-06 -->

# vector

## Purpose

4-stage vector store deep security audit pipeline. Scans Chroma, Pinecone, and pgvector databases for PII leakage, RAG poisoning, embedding inversion risks, anomalous content, and multi-tenancy isolation failures.

## Key Files

| File | Description |
|------|-------------|
| `scanner.ts` | `VectorScanner` — orchestrates 4-stage pipeline: metadata profiling, content scan, active probing, inversion verification |
| `adapter.ts` | `AdapterFactory` — creates adapters from config with `${ENV_VAR}` resolution and validation |
| `chroma-adapter.ts` | `ChromaAdapter` — Chroma SQLite adapter with `better-sqlite3`, fallback binary extraction |
| `pinecone-adapter.ts` | `PineconeAdapter` — Pinecone REST API adapter with rate limiting and namespace iteration |
| `pgvector-adapter.ts` | `PgvectorAdapter` — PostgreSQL pgvector adapter with full-text search, RLS policy detection |
| `risk-profiler.ts` | `profileStore()` — computes `StoreRiskProfile` from metadata, inversion risk, isolation risk |
| `anomaly-detector.ts` | `AnomalyDetector` — k-means clustering outliers, temporal spike detection, metadata anomalies |
| `converters.ts` | `createConverters()` — per-scan finding ID generators and type converters (anomaly, inversion, probe → Finding) |
| `isolation-auditor.ts` | `auditIsolation()` — multi-tenancy collection isolation risk assessment |
| `inversion-scorer.ts` | `scoreInversionRisk()` — model-based embedding inversion risk scoring |
| `kmeans.ts` | K-means++ clustering with outlier detection (pure TypeScript, no deps) |
| `random-projection.ts` | Gaussian random projection for dimensionality reduction before clustering |
| `prng.ts` | `makePrng()` — deterministic LCG pseudo-random number generator for reproducible tests |
| `cosine.ts` | `cosineSimilarity()` — vector similarity calculation |
| `binary-strings.ts` | `extractReadableStrings()` — extracts human-readable text from binary/mixed content |

## Subdirectories

| Directory | Purpose |
|-----------|---------|
| `probes/` | Active retrieval probing: 12 built-in adversarial probes, probe execution, risk evaluation |
| `inversion/` | Embedding inversion verification: cosine similarity, probe phrase library, external provider interface |

## For AI Agents

### Working In This Directory

- The `VectorStoreAdapter` interface is defined in `src/types.ts` — all 3 adapters implement it
- `scanner.ts` creates per-scan converter instances via `createConverters()` to avoid module-level mutable state
- Adapters use dynamic imports (`await import('better-sqlite3')`, `await import('pg')`) — these are optional dependencies
- After changes, run `npm run lint` (tsc) then `npm test` — vector tests are in `test/unit/vector/`

### 4-Stage Pipeline

```
Stage 1: Metadata Profiling (always runs)
  └→ profileStore() → StoreRiskProfile
      ├→ InversionScorer (model-based risk)
      └→ IsolationAuditor (multi-tenancy)

Stage 2: Content Scan + Anomaly Detection (optional)
  ├→ adapter.scanDocuments() → DetectionEngine
  └→ AnomalyDetector (cluster outliers, temporal spikes, metadata anomalies)

Stage 3: Active Retrieval Probing (optional)
  └→ ProbeRunner → ProbeEvaluator
      ├→ 12 built-in probes (injection, pii_leak, poisoning, boundary)
      ├→ Custom probes (user-supplied)
      └→ Dynamic probes (from Stage 2 rag_poisoning / llm_security findings)

Stage 4: Embedding Inversion Verification (optional, high-risk only)
  └→ InversionVerifier
      ├→ Cross-similarity analysis (no endpoint needed)
      └→ Probe phrase embedding comparison (requires --embedding-endpoint)
```

### Adapter Interface

All adapters must implement: `connect()`, `getMetadata()`, `scanDocuments(strategy)`, `sampleEmbeddings(count)`, `query(probe)`, `close()`. The `query()` method supports Stage 3 active probing — Chroma uses SQLite LIKE, pgvector uses full-text search, Pinecone uses zero-vector + keyword matching (limitation: no semantic retrieval without embedding endpoint).

### Key Design Decisions

- `better-sqlite3` and `pg` are optional dependencies — adapters fail gracefully if not installed
- ChromaAdapter caches table names after first schema detection to avoid repeated `sqlite_master` queries
- Rate limiting is configurable per-adapter (default 1 req/sec for Pinecone) and per-probe (`probeRateLimitMs`)
- Finding types: `rag_poisoning`, `cluster_outlier`, `temporal_spike`, `metadata_anomaly`, `probe_hit`, `inversion_match`, `isolation_failure`

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
