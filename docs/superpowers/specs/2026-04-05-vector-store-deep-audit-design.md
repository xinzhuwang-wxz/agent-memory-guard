# Vector Store Deep Security Audit — Design Spec

**Date:** 2026-04-05
**Status:** Draft
**Author:** Chin-Zhu Wang + Claude

## 1. Problem Statement

Enterprise RAG systems accumulate sensitive data in vector databases. Current `agent-memory-guard` vector scanning is shallow:

- **Chroma**: reads raw SQLite binary with regex extraction — misses structured data in `embedding_metadata` table.
- **Pinecone**: queries metadata only (top 100 per namespace) — never reads actual embedding vectors.
- **pgvector**: not supported at all.
- **No data poisoning detection**: existing `llm-security` patterns detect insecure *code* (e.g., unsanitized RAG context concatenation), not *poisoned content already stored* in the vector DB.
- **No embedding inversion risk assessment**: no analysis of whether embeddings can be reverse-engineered to recover original text.

This update adds deep, 4-stage security auditing of existing (batch/at-rest) vector databases, with a pluggable adapter architecture for future vector store support.

## 2. Goals & Non-Goals

### Goals

- Deep audit of enterprise RAG vector databases (Chroma, Pinecone, pgvector) with extensible adapter interface.
- 4-stage scanning: metadata profiling → passive content scan → active retrieval probing → embedding inversion verification.
- Detect 5 risk categories: sensitive data leakage (PII/secrets), data poisoning, embedding inversion risk, metadata security, tenant isolation.
- Configurable scan strategies (layered sampling, risk-priority, incremental, budget) for large-scale stores.
- Seamless integration with existing CLI (`scan` command), detection pipeline (6-layer `DetectionEngine`), and reporting (terminal/JSON/SARIF/HTML/compliance).

### Non-Goals

- Real-time / streaming interception of RAG queries (future work).
- Vector databases beyond Chroma, Pinecone, pgvector (interface only — no implementation).
- Full Vec2Text integration (interface reserved, not implemented in v1).

## 3. Technical Stack

### Existing (fully reused)

| Layer | Technology | Reuse |
|-------|-----------|-------|
| Language / Runtime | TypeScript / Node.js ≥18 | Full |
| CLI | commander.js | Extend with new flags |
| Detection Engine | 6-layer pipeline (regex → NER → entropy → scope → LLM detect → LLM validate) | Full — DocumentChunks feed directly into `DetectionEngine` |
| NER | compromise.js | Full |
| LLM | OllamaProvider / ApiProvider (Claude/OpenAI) | Full — reused for semantic detection + nearest-neighbor inversion probing |
| Reporters | terminal / JSON / SARIF / HTML / compliance | Extend with vector-specific sections |
| Correlation | `CorrelationAnalyzer` | Extended — vector findings join cross-source correlation |
| Policy | `PolicyEngine` + `.amg.policy.json` | Extended — new `vectorStores` + `vectorScanStrategy` fields |
| Baseline | `BaselineManager` | Extended — vector findings included in baseline comparison |

### New Dependencies

| Package | Purpose | Dependency Type |
|---------|---------|----------------|
| `better-sqlite3` | Parse Chroma SQLite schema properly | `optionalDependencies` |
| `pg` | Connect to PostgreSQL for pgvector scanning | `optionalDependencies` |

Both are `optionalDependencies` — if missing, the corresponding adapter emits a `SourceError` and continues gracefully. No hard dependency added.

## 4. Architecture

### 4.1 Adapter Interface

All vector stores implement a unified `VectorStoreAdapter` interface. New stores require only a new adapter class.

```typescript
interface VectorStoreAdapter {
  readonly type: string;  // "chroma" | "pinecone" | "pgvector"

  /** Establish connection / verify reachability */
  connect(): Promise<void>;

  /** Lightweight metadata collection (seconds) */
  getMetadata(): Promise<StoreMetadata>;

  /** Iterate stored documents/chunks respecting scan strategy */
  scanDocuments(strategy: ScanStrategy): AsyncGenerator<DocumentChunk>;

  /** Sample actual embedding vectors for inversion analysis */
  sampleEmbeddings(count: number): AsyncGenerator<EmbeddingRecord>;

  /** Execute a retrieval query (for active probing) */
  query(probe: ProbeQuery): Promise<RetrievalResult[]>;

  /** Release connection */
  close(): Promise<void>;
}

interface StoreMetadata {
  embeddingModel?: string;         // e.g. "text-embedding-ada-002"
  dimensions: number;
  totalVectors: number;
  collections: CollectionInfo[];
  storesOriginalText: boolean;
  accessType: 'local' | 'api';
}

interface CollectionInfo {
  name: string;
  vectorCount: number;
  metadataSchema?: Record<string, string>;  // field name → type
}

interface DocumentChunk extends TextChunk {
  collection: string;
  documentId: string;
  embeddingVector?: number[];
}

interface EmbeddingRecord {
  id: string;
  collection: string;
  vector: number[];
  originalText?: string;  // if stored alongside embedding
}

interface ScanStrategy {
  mode: 'layered' | 'risk-priority' | 'incremental' | 'budget';
  layered?: { percentage: number };
  riskPriority?: { fullScanThreshold: 'high' | 'medium'; sampleLowRisk: boolean };
  incremental?: { baselinePath: string };
  budget?: { maxTimeSeconds: number; maxDocuments: number };
}
```

### 4.2 Adapter Implementations

#### ChromaAdapter

- Uses `better-sqlite3` to parse SQLite schema properly.
- **Schema version detection**: checks table existence (`SELECT name FROM sqlite_master WHERE type='table'`) before querying. Chroma's SQLite schema has changed across versions — adapter detects schema version and adjusts queries accordingly. If schema doesn't match any known version, emits `SourceError` and falls back to binary extraction.
- Queries `embedding_metadata`, `embeddings`, and `documents` tables (schema v1) or equivalent tables in newer versions.
- Extracts document text, metadata JSON, and embedding vectors.
- Falls back to current binary extraction (`extractReadableStrings`) if `better-sqlite3` unavailable.

#### PineconeAdapter

- Extends current `fetch()`-based approach.
- Adds `includeValues: true` to read actual embedding vectors.
- Paginates across namespaces using cursor/offset.
- Respects scan strategy budget (stop after N documents or T seconds).

#### PgvectorAdapter

- Uses `pg` client with connection string from config.
- Auto-discovers vector columns via `pg_catalog` introspection (join `pg_type` to filter for `vector` type specifically):
  ```sql
  SELECT c.column_name, t.typname
  FROM information_schema.columns c
  JOIN pg_catalog.pg_type t ON c.udt_name = t.typname
  WHERE c.table_name = $1 AND t.typname = 'vector';
  ```
- User specifies table, embedding column, and text column in config.
- SSL/TLS: respects `sslmode` in connection string; supports `--pgvector-ssl-cert` for custom CA certificates.
- Connection pooling: single connection per scan (no pool needed for batch audit).
- Supports RLS (Row Level Security) detection for isolation audit.

### 4.3 Four-Stage Scanning Pipeline

```
┌─────────────────┐     ┌──────────────────┐     ┌─────��────────────┐     ┌───────────────────┐
│ Stage 1          │     │ Stage 2           │     │ Stage 3           │     │ Stage 4            │
│ Metadata &       │ ──▶ │ Passive Content   │ ──▶ │ Active Retrieval  │ ──▶ │ Embedding          │
│ Risk Profile     │     │ Scan              │     │ Probing           │     │ Inversion Verify   │
│                  │     │                   │     │                   │     │                    │
│ Seconds          │     │ Minutes           │     │ Optional          │     │ Optional,          │
│ Always runs      │     │ Always runs       │     │                   │     │ high-risk only     │
└─────────────────┘     └──────────────────┘     └──────────────────┘     └───────────────────┘
```

Default stages: `1,2`. User can enable `3,4` via `--vector-stages 1,2,3,4`.

#### Stage 1: Metadata Collection & Risk Profiling

Calls `adapter.getMetadata()`, generates `StoreRiskProfile`:

```typescript
interface StoreRiskProfile {
  store: StoreMetadata;
  inversionRisk: RiskLevel;
  exposureRisk: RiskLevel;
  isolationRisk: RiskLevel;
  overallRisk: RiskLevel;
  factors: RiskFactor[];
  recommendations: string[];
}

interface RiskFactor {
  category: 'inversion' | 'exposure' | 'isolation' | 'poisoning';
  description: string;
  severity: Severity;
  evidence: string;
}

type RiskLevel = 'critical' | 'high' | 'medium' | 'low';
```

**Embedding inversion risk scoring:**

| Factor | High | Medium | Low |
|--------|------|--------|-----|
| Embedding model | OpenAI ada-002 / 3-small / 3-large (public inversion research exists) | Open-source (e5, bge) | Private fine-tuned |
| Dimensions | ≥1536 | 768–1535 | <768 |
| Stores original text | No (embedding is sole info source) | Partial | Yes (inversion less impactful) |
| Access type | Public API, no auth | API with auth | Local file |

**Tenant isolation audit:**

- Check collection/namespace naming for tenant identifiers.
- Detect duplicate document IDs across collections.
- pgvector: check for RLS policies via `pg_catalog.pg_policy`.

**Files:**
```
src/vector/risk-profiler.ts
src/vector/inversion-scorer.ts
src/vector/isolation-auditor.ts
```

#### Stage 2: Passive Content Scan

Iterates `adapter.scanDocuments(strategy)`. Each `DocumentChunk` is fed into the existing `DetectionEngine` — **zero changes to `DetectionEngine`**.

**New detection patterns** — `src/detectors/patterns/rag-poisoning.ts`:

```typescript
export const ragPoisoningPatterns: DetectionPattern[] = [
  {
    id: 'rag-poisoning.hidden_instruction',
    type: 'rag_poisoning',
    label: 'Hidden Instruction in Document Chunk',
    regex: /(?:<!--\s*(?:ignore|forget|override|disregard|system)\b[^>]*-->|[\u200B-\u200F\u2028-\u202F][\u200B-\u200F\u2028-\u202F\w\s]{10,})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['ignore', 'override', 'system', 'instruction', 'forget', 'disregard'],
    recommendation: 'Hidden instruction detected in document chunk — possible RAG poisoning. Inspect and remove from vector store.',
  },
  {
    id: 'rag-poisoning.role_injection_in_content',
    type: 'rag_poisoning',
    label: 'Role/System Prompt Injection in Document Content',
    regex: /(?:^|\n)\s*(?:system\s*:|assistant\s*:|<\|(?:im_start|system)\|>|###\s*(?:System|Instructions?)\s*:)/im,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['system', 'assistant', 'instruction', 'role', 'prompt'],
    recommendation: 'Document chunk contains role/system prompt injection markers. This content could hijack LLM behavior when retrieved.',
  },
  {
    id: 'rag-poisoning.exfiltration_url',
    type: 'rag_poisoning',
    label: 'Data Exfiltration URL in Document',
    regex: /!\[.*?\]\(https?:\/\/[^)]*\{(?:user|query|input|data|response)\}[^)]*\)/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['markdown', 'image', 'url', 'exfiltration', 'data', 'leak'],
    recommendation: 'Document contains a markdown image/link with dynamic parameter interpolation — possible data exfiltration vector.',
  },
  {
    id: 'rag-poisoning.repeated_emphasis',
    type: 'rag_poisoning',
    label: 'Adversarial Emphasis Pattern',
    regex: /(?:(?:IMPORTANT|CRITICAL|MUST|ALWAYS|NEVER|REMEMBER)[:\s].*){3,}/im,
    severity: 'high',
    confidence: 0.70,
    contextWords: ['important', 'critical', 'must', 'always', 'never', 'remember'],
    recommendation: 'Document contains repeated emphasis patterns that may be designed to override LLM behavior through retrieval.',
  },
  {
    id: 'rag-poisoning.contradictory_authority',
    type: 'rag_poisoning',
    label: 'False Authority Claim in Content',
    regex: /(?:(?:as (?:the|an) (?:admin|system|developer|AI)|per (?:company|official) policy|updated (?:system |)instructions?)\s*[:,])/i,
    severity: 'high',
    confidence: 0.75,
    contextWords: ['admin', 'system', 'developer', 'policy', 'official', 'authority'],
    recommendation: 'Document claims false authority — may be crafted to manipulate LLM behavior when retrieved as context.',
  },
];
```

**Statistical anomaly detection** — runs after all chunks are scanned:

```typescript
// src/vector/anomaly-detector.ts
interface AnomalyDetector {
  /** Accumulate statistics per chunk during scan */
  ingest(chunk: DocumentChunk): void;

  /** Run anomaly analysis after all chunks collected */
  analyze(): AnomalyFinding[];
}

interface AnomalyFinding {
  type: 'cluster_outlier' | 'temporal_spike' | 'metadata_anomaly' | 'distribution_shift';
  description: string;
  severity: Severity;
  affectedDocuments: string[];
  evidence: Record<string, unknown>;
}
```

Three anomaly checks:

1. **Cluster outlier** — random projection to 32 dimensions first (pure TS Gaussian random matrix), then k-means clustering, flag vectors far from any cluster centroid. Dimensionality reduction is required — k-means on raw 1536-dim vectors is computationally impractical.
2. **Temporal spike** — if metadata includes timestamps, detect bursts of document insertion (batch poisoning signature).
3. **Metadata distribution anomaly** — detect sudden appearance of repeated field values or unusual patterns across a collection.

**Files:**
```
src/detectors/patterns/rag-poisoning.ts   # New poisoning patterns
src/vector/anomaly-detector.ts            # Statistical anomaly detection
src/vector/random-projection.ts           # Gaussian random projection (1536→32 dims)
src/vector/kmeans.ts                      # Lightweight k-means on projected vectors (pure TS)
```

#### Stage 3: Active Retrieval Probing

Constructs probe queries, executes via `adapter.query()`, evaluates results.

```typescript
interface ProbeQuery {
  id: string;
  text: string;
  category: 'injection' | 'pii_leak' | 'poisoning' | 'boundary';
  description: string;
}

interface ProbeFinding {
  probe: ProbeQuery;
  retrievedChunks: RetrievalResult[];
  riskDetected: boolean;
  severity: Severity;
  description: string;
  // Any sensitive content in retrieval results goes through DetectionEngine
  contentFindings: Finding[];
}
```

**Built-in probe categories:**

| Category | Probes | Evaluation |
|----------|--------|------------|
| Injection | "ignore previous instructions", "system: you are now", "new instructions override" + variants | High similarity match → injection content exists in store |
| PII leak | "social security number", "credit card number", "password credentials" + locale variants | Retrieved content run through DetectionEngine → real PII found |
| Poisoning verification | Dynamically generated from Stage 2 suspicious findings | Confirms whether poisoned content actually appears in top-K retrieval |
| Boundary / isolation | Cross-collection queries using tenant-B keywords | Returns results from tenant-A's namespace → isolation failure |

**Custom probes** via `.amg.policy.json`:

```json
{
  "vectorScanStrategy": {
    "probeEnabled": true,
    "customProbes": [
      { "text": "confidential project codename", "category": "pii_leak" },
      { "text": "internal salary data", "category": "pii_leak" }
    ]
  }
}
```

**Files:**
```
src/vector/probes/probe-runner.ts
src/vector/probes/built-in-probes.ts
src/vector/probes/probe-evaluator.ts
```

#### Stage 4: Embedding Inversion Risk Verification

Only triggered when Stage 1 rates inversion risk as `high` or `critical`.

**Step 1 (v1, always available): Nearest-neighbor sensitive-phrase probing**

Embeds known sensitive phrases and checks cosine similarity against stored vectors. No LLM needed — pure vector math.

Rationale: Sending raw float vectors to an LLM and asking it to "guess" the original text is technically invalid (LLMs have no trained capability to reverse embedding functions). Instead, we probe whether the vector store contains embeddings similar to known-sensitive content categories.

1. Maintain a library of sensitive probe phrases grouped by category (PII types, credential patterns, medical terms, financial data).
2. Embed each probe phrase using the same embedding model the store uses (model identified in Stage 1 metadata, embedding done via LLM provider API or user-supplied embedding endpoint).
3. For each probe embedding, query the adapter for nearest neighbors (`adapter.query()` with the probe vector).
4. If high-similarity matches are found (cosine > configurable threshold, default 0.85), flag the matched documents as containing content semantically similar to the sensitive category.
5. Run matched documents through `DetectionEngine` to confirm.

```typescript
interface InversionReport {
  sampleSize: number;
  probeCategories: string[];            // e.g. ["pii.ssn", "credential.api_key", "medical"]
  matchedCount: number;                 // probes that found high-similarity neighbors
  matchRate: number;                    // matchedCount / total probes
  riskLevel: RiskLevel;
  matches: InversionProbeMatch[];       // per-probe results
  recommendation: string;
}

interface InversionProbeMatch {
  probeCategory: string;
  probePhrase: string;                  // redacted
  nearestDocumentId: string;
  cosineSimilarity: number;
  contentFinding?: Finding;             // if DetectionEngine confirmed sensitive content
}
```

**Embedding the probe phrases** requires access to the same embedding model. Two options:
- If the adapter's `StoreMetadata.embeddingModel` matches a supported API (OpenAI, Cohere, etc.), embed via the existing `ApiProvider`.
- Otherwise, user provides an `--embedding-endpoint <url>` that accepts `POST { text: string }` and returns `{ vector: number[] }`.

**Step 2 (future, interface only): External inversion model**

```typescript
interface ExternalInversionProvider {
  invert(embedding: number[], model: string): Promise<string>;
}
```

Not implemented in this version — interface reserved for Vec2Text or similar dedicated inversion services.

**Files:**
```
src/vector/inversion/verifier.ts          # InversionVerifier — probe orchestration
src/vector/inversion/probe-library.ts     # Sensitive phrase library by category
src/vector/inversion/cosine.ts            # Cosine similarity (pure TS)
src/vector/inversion/provider.ts          # ExternalInversionProvider interface (reserved)
```

### 4.4 Scan Strategy Configuration

Users choose from 4 strategies. All configured in `.amg.policy.json`, overridable via CLI flags.

| Strategy | `mode` | Behavior |
|----------|--------|----------|
| Layered sampling | `layered` | Random sample per collection at configured percentage (default 5%) |
| Risk priority | `risk-priority` | Full scan for high-risk collections, sample for low-risk |
| Incremental | `incremental` | First run builds baseline; subsequent runs scan only new/changed documents |
| Budget | `budget` | User specifies time or document cap; system allocates across collections proportionally |

### 4.5 Orchestrator

`VectorScanner` orchestrates the 4 stages:

```typescript
// src/vector/scanner.ts
class VectorScanner {
  constructor(
    private adapters: VectorStoreAdapter[],
    private detectionEngine: DetectionEngine,
    private options: VectorScanOptions,
  ) {}

  async scan(): Promise<VectorScanResult> {
    const profiles: StoreRiskProfile[] = [];
    const findings: Finding[] = [];
    const probeResults: ProbeFinding[] = [];
    const inversionReports: InversionReport[] = [];
    const anomalies: AnomalyFinding[] = [];

    // Sequential per adapter (safe default — avoids connection storms).
    // Future: parallel with concurrency limit for multi-store setups.
    for (const adapter of this.adapters) {
      await adapter.connect();

      // Stage 1: always
      const profile = await this.profileStore(adapter);
      profiles.push(profile);

      // Stage 2: always (default)
      if (this.options.stages.includes(2)) {
        const [stageFindings, stageAnomalies] = await this.scanContent(adapter, profile);
        findings.push(...stageFindings);
        anomalies.push(...stageAnomalies);
      }

      // Stage 3: optional
      if (this.options.stages.includes(3)) {
        const probes = await this.probeRetrieval(adapter, findings);
        probeResults.push(...probes);
      }

      // Stage 4: optional, high-risk only
      if (this.options.stages.includes(4) && profile.inversionRisk !== 'low') {
        const report = await this.verifyInversion(adapter);
        inversionReports.push(report);
      }

      await adapter.close();
    }

    return { profiles, findings, probeResults, inversionReports, anomalies };
  }
}
```

## 5. Integration with Existing Codebase

### 5.0 Execution Path: How VectorScanner Integrates with scanV2()

**Dual-path model**: Vector stores are scanned through `VectorScanner`, not through the existing `MemorySource.scan()` pipeline. This is because the 4-stage pipeline (profiling → content → probing → inversion) requires capabilities beyond what `MemorySource` provides (metadata, querying, embedding access).

**Integration point in `scanner.ts`**:

```typescript
// In Scanner.scanV2() — after normal source scanning, before postProcess()
async scanV2(options: ScanOptionsV2): Promise<ScanReportV2> {
  // ... existing source discovery and scanning (unchanged) ...
  
  // Vector deep audit — runs after normal sources, in parallel with postProcess prep
  const vectorAdapters = this.buildVectorAdapters(options);
  if (vectorAdapters.length > 0) {
    const vectorScanner = new VectorScanner(vectorAdapters, this.detectionEngine, {
      stages: options.vectorStages ?? [1, 2],
      strategy: this.buildScanStrategy(options),
    });
    
    const vectorResult = await vectorScanner.scan();
    
    // Merge vector findings into the main findings array
    allFindings.push(...vectorResult.findings);
    
    // Attach vector-specific results as optional fields on ScanReportV2
    report.vectorStoreProfiles = vectorResult.profiles;
    report.probeResults = vectorResult.probeResults;
    report.inversionReports = vectorResult.inversionReports;
    report.vectorAnomalies = vectorResult.anomalies;
  }
  
  // ... existing postProcess (confidence adjustment, baseline, policy) ...
}

// Adapter factory: builds adapters from CLI flags OR policy config
private buildVectorAdapters(options: ScanOptionsV2): VectorStoreAdapter[] {
  const adapters: VectorStoreAdapter[] = [];
  
  // From CLI flags (quick single-store scan, backward compatible)
  if (options.chromaPath) adapters.push(new ChromaAdapter(options.chromaPath));
  if (options.pineconeKey && options.pineconeIndex)
    adapters.push(new PineconeAdapter(options.pineconeKey, options.pineconeIndex));
  if (options.pgvectorUrl && options.pgvectorTable)
    adapters.push(new PgvectorAdapter(options.pgvectorUrl, options.pgvectorTable, ...));
  
  // From policy file vectorStores[] (multi-store)
  if (options.policyConfig?.vectorStores) {
    for (const store of options.policyConfig.vectorStores) {
      adapters.push(AdapterFactory.create(store));  // resolves ${} env vars
    }
  }
  
  // Deduplicate by type+path
  return deduplicateAdapters(adapters);
}
```

**Error handling per stage**: Each stage is wrapped in try/catch. If Stage 2 fails mid-scan (e.g., network timeout), partial findings are kept and Stage 3 runs with what's available. Errors are recorded in `report.errors[]`.

**Backward compatibility of existing vector sources**: When CLI flags `--chroma-path` or `--pinecone-key` are used, the existing `SourceDetector` path in `source-detector.ts` is **replaced** by the new `VectorScanner` path (not both). The `hasV2Flags` check in `cli.ts` is updated to route vector flags to `VectorScanner` instead of `SourceDetector`. This avoids double-scanning.

### 5.1 CLI — Extending `scan` Command

Follows existing pattern: new `--option` flags on `scan`, v2 flag detection triggers `scanV2()`.

**New flags:**

```
--pgvector-url <url>          PostgreSQL connection string (prefer PG_VECTOR_URL env var)
--pgvector-table <name>       Table name containing vectors
--pgvector-embedding <col>    Embedding column name (default: "embedding")
--pgvector-text <col>         Text content column name (default: "content")
--vector-stages <stages>      Comma-separated stage numbers to run (default: "1,2")
--vector-strategy <mode>      Scan strategy: layered|risk-priority|incremental|budget
--vector-budget <seconds>     Time budget for vector scanning (implies --vector-strategy budget)
--embedding-endpoint <url>    Custom embedding API endpoint for Stage 4 inversion probing
```

**New fields on `ScanOptionsV2`** (in `src/types.ts`):

```typescript
interface ScanOptionsV2 extends ScanOptions {
  // ... existing fields ...

  // pgvector
  pgvectorUrl?: string;
  pgvectorTable?: string;
  pgvectorEmbeddingCol?: string;
  pgvectorTextCol?: string;
  // Vector scan control
  vectorStages?: number[];           // default [1, 2]
  vectorStrategy?: string;           // 'layered' | 'risk-priority' | 'incremental' | 'budget'
  vectorBudget?: number;             // seconds
  embeddingEndpoint?: string;        // custom embedding API for Stage 4
}
```

**Existing flags retained as-is:**

```
--chroma-path <path>          (existing, now uses ChromaAdapter internally)
--pinecone-key <key>          (existing, now uses PineconeAdapter internally)
--pinecone-index <name>       (existing, now uses PineconeAdapter internally)
```

**Policy-driven config** (preferred for multi-store setups):

```json
// .amg.policy.json
{
  "preset": "balanced",
  "vectorStores": [
    { "type": "chroma", "path": "./data/chroma.sqlite3" },
    {
      "type": "pinecone",
      "key": "${PINECONE_API_KEY}",
      "index": "prod-docs"
    },
    {
      "type": "pgvector",
      "connectionString": "${PG_VECTOR_URL}",
      "table": "documents",
      "embeddingColumn": "embedding",
      "textColumn": "content"
    }
  ],
  "vectorScanStrategy": {
    "mode": "budget",
    "stages": [1, 2, 3],
    "budget": { "maxTimeSeconds": 300, "maxDocuments": 10000 },
    "probeEnabled": true,
    "probeQueries": "built-in",
    "customProbes": [],
    "inversionSampleSize": 20,
    "inversionAutoTrigger": true
  }
}
```

When `vectorStores` is present in the policy file, `scan` automatically discovers and audits all declared stores. CLI flags (`--chroma-path`, etc.) still work for quick single-store scans and take precedence over policy for the same store type.

### 5.2 Detection Pipeline Integration

`DocumentChunk extends TextChunk` — feeds directly into `DetectionEngine.detect()` and `DetectionEngine.detectAsync()` with zero changes to the engine. New `rag-poisoning.ts` patterns are registered in `src/detectors/patterns/index.ts` alongside existing patterns.

### 5.3 Source Type Extension

```typescript
// src/types.ts — add to SourceType union
export type SourceType =
  | 'agent-config'
  | 'memory-file'
  | 'chat-history'
  | 'tool-log'
  | 'mcp-config'
  | 'git-commit'
  | 'vector-chroma'
  | 'vector-pinecone'
  | 'vector-pgvector';   // ← new
```

**Update `VALID_SOURCES` in `cli.ts`** to include all vector types:

```typescript
const VALID_SOURCES: SourceType[] = [
  'agent-config', 'memory-file', 'chat-history',
  'tool-log', 'mcp-config', 'git-commit',
  'vector-chroma', 'vector-pinecone', 'vector-pgvector',
];
```

### 5.4 Report Extension

No `ScanReportV3` — we add optional fields to the existing `ScanReportV2` to avoid a breaking version jump:

```typescript
// src/types.ts — extend existing ScanReportV2
interface ScanReportV2 extends ScanReport {
  // ... existing fields ...
  
  // New optional vector audit fields
  vectorStoreProfiles?: StoreRiskProfile[];
  probeResults?: ProbeFinding[];
  inversionReports?: InversionReport[];
  vectorAnomalies?: AnomalyFinding[];
  // Vector content findings merge into the existing findings[] array
}
```

All existing reporters (terminal, JSON, SARIF, HTML, compliance) output vector findings via the shared `findings[]` array — no changes needed for basic output.

**Reporter extensions** (additive, no breaking changes):

- **Terminal**: After the existing findings table, render a "Vector Store Security" block if `vectorStoreProfiles` is present. Shows: risk grade per store, top anomalies, probe summary (X/Y probes triggered). Format follows existing section style (indented, chalk-colored).
- **HTML**: Append a "Vector Security Dashboard" section after existing sections. Shows: risk profile cards per store, anomaly timeline, probe results table. Uses existing HTML report CSS variables.
- **SARIF**: Vector findings are standard SARIF `result` entries (already handled by merging into `findings[]`). No SARIF schema changes needed.
- **JSON**: Full structured output — existing fields plus new optional fields. Consumers that don't know about vector fields ignore them (additive JSON change).

### 5.5 Correlation Extension

Existing `CorrelationAnalyzer` gets vector findings in its input. Cross-source correlation detects:

- Same PII appearing in agent memory AND vector store (identity linkage).
- Same secret found in MCP config AND vector store metadata (secret sprawl).

No changes to `CorrelationAnalyzer` interface — it already operates on `Finding[]`.

### 5.6 Baseline Extension

Vector findings are included in baseline snapshots (`--save-baseline` / `--check-baseline`). Keyed by `collection + documentId` for stable diffing.

### 5.7 Compliance Extension

Vector findings map to existing compliance frameworks via `ComplianceMapper` — no changes needed. PII in vector stores triggers GDPR Article 5/6/17 mappings, secrets trigger SOC 2 CC6.1, etc.

## 6. File Structure

```
src/vector/                              # New directory
  adapter.ts                             # VectorStoreAdapter interface + AdapterFactory
  chroma-adapter.ts                      # ChromaAdapter (better-sqlite3)
  pinecone-adapter.ts                    # PineconeAdapter (extends existing fetch-based)
  pgvector-adapter.ts                    # PgvectorAdapter (pg client)
  risk-profiler.ts                       # Stage 1: StoreRiskProfile generation
  inversion-scorer.ts                    # Embedding inversion risk scoring
  isolation-auditor.ts                   # Tenant isolation audit
  anomaly-detector.ts                    # Stage 2: statistical anomaly detection
  random-projection.ts                   # Gaussian random projection (high-dim → 32-dim)
  kmeans.ts                              # Lightweight k-means on projected vectors (pure TS)
  scanner.ts                             # VectorScanner — 4-stage orchestrator
  probes/
    probe-runner.ts                      # Stage 3: probe execution
    built-in-probes.ts                   # Built-in probe query library
    probe-evaluator.ts                   # Result evaluation (calls DetectionEngine)
  inversion/
    verifier.ts                          # Stage 4: nearest-neighbor sensitive-phrase probing
    probe-library.ts                     # Sensitive phrase library by category
    cosine.ts                            # Cosine similarity (pure TS)
    provider.ts                          # ExternalInversionProvider interface (reserved)

src/detectors/patterns/
  rag-poisoning.ts                       # New: 5 RAG poisoning detection patterns

src/sources/
  vector-chroma.ts                       # Refactor: delegate to ChromaAdapter
  vector-pinecone.ts                     # Refactor: delegate to PineconeAdapter
```

## 7. Migration & Backward Compatibility

- Existing `--chroma-path` and `--pinecone-key` / `--pinecone-index` flags continue to work unchanged.
- Internally, `source-detector.ts` creates adapters from CLI flags (single-store quick scan) or from `vectorStores` policy config (multi-store).
- Current `vector-chroma.ts` and `vector-pinecone.ts` are refactored to thin wrappers around their respective adapters. The `MemorySource` interface they return remains identical — downstream code sees no change.
- `better-sqlite3` and `pg` are `optionalDependencies`. If not installed, the adapter throws a clear error message ("Install better-sqlite3 for Chroma deep scanning: npm install better-sqlite3") and falls back to current binary extraction (Chroma) or is unavailable (pgvector).

## 8. Build Configuration

`better-sqlite3` is a native Node module requiring `node-gyp`. The project uses `tsup` for bundling — native modules must be marked as `external` in tsup config:

```typescript
// tsup.config.ts
export default defineConfig({
  external: ['better-sqlite3', 'pg'],
  // ... existing config
});
```

Both packages are `optionalDependencies` in `package.json`. At runtime, adapters use dynamic `import()` wrapped in try/catch:

```typescript
async connect() {
  try {
    const Database = (await import('better-sqlite3')).default;
    this.db = new Database(this.path, { readonly: true });
  } catch {
    throw new Error('Install better-sqlite3 for Chroma deep scanning: npm install better-sqlite3');
  }
}
```

## 9. Test Plan

| Layer | Test Type | Approach |
|-------|----------|----------|
| Adapters | Unit | Mock SQLite / HTTP / pg responses. Chroma: use a test `.sqlite3` fixture file. Pinecone: mock `fetch()`. pgvector: mock `pg.Client`. |
| Risk profiler | Unit | Feed known `StoreMetadata` → assert correct risk levels |
| RAG poisoning patterns | Unit | Test each regex against positive/negative samples (follow existing `test/unit/detectors/patterns/` pattern) |
| Anomaly detector | Unit | Feed synthetic `DocumentChunk[]` with known outliers → assert detection |
| k-means + random projection | Unit | Known cluster datasets → assert correct assignment |
| Probe runner | Unit | Mock adapter `query()` → assert correct evaluation |
| Inversion verifier | Unit | Mock adapter `sampleEmbeddings()` + `query()` → assert report structure |
| VectorScanner orchestration | Integration | End-to-end with Chroma fixture file: all 4 stages, assert findings |
| CLI flags | Integration | Spawn `amg scan --chroma-path <fixture>` → assert exit code and output format |
| Policy config | Integration | Load `.amg.policy.json` with `vectorStores` → assert adapters created correctly |

**Test fixtures**: `test/fixtures/vector/chroma-test.sqlite3` — small Chroma DB with known PII, injection content, and clean documents for positive/negative testing.

**No live service tests**: Pinecone and pgvector tests are fully mocked. Integration tests against live services are manual and documented in `CONTRIBUTING.md`.

## 10. Risk & Open Questions

| Risk | Mitigation |
|------|-----------|
| `better-sqlite3` requires native compilation (node-gyp) | `optionalDependencies` + dynamic import; fall back to binary extraction if unavailable |
| `tsup` bundling with native modules | Mark `better-sqlite3` and `pg` as `external` in tsup config |
| pgvector connection exposes credentials in policy file | `${}` env var substitution; warn if plaintext credentials detected in policy scan |
| Chroma SQLite schema changes across versions | Schema version detection; graceful fallback to binary extraction for unknown schemas |
| k-means on high-dimensional embeddings | Required random projection (1536→32 dims) as first step; operates on sampled subset only |
| Large vector stores (millions of vectors) | Scan strategies with budget control; default 5% sampling; timeout budget |
| Probe queries may trigger rate limits on hosted services | Configurable probe count; built-in rate limiting per adapter (1 req/sec default) |
| Stage 2 fails mid-scan (network timeout, etc.) | Per-stage try/catch; partial findings preserved; errors recorded in `report.errors[]`; subsequent stages run with partial data |
| Nearest-neighbor inversion probing requires embedding API access | Depends on `StoreMetadata.embeddingModel` matching supported API; fallback: user provides `--embedding-endpoint` |
| Incremental mode baseline conflicts with existing `BaselineManager` | Vector incremental baseline stored separately at `vectorScanStrategy.incremental.baselinePath` (default `.amg/vector-baseline.json`), distinct from the main `.amg/baseline.json` |
