export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type DetectorType = 'regex' | 'ner' | 'semantic' | 'anomaly' | 'probe' | 'inversion';

export type SourceType =
  | 'agent-config'
  | 'memory-file'
  | 'chat-history'
  | 'tool-log'
  | 'mcp-config'
  | 'git-commit'
  | 'vector-chroma'
  | 'vector-pinecone'
  | 'vector-pgvector';

// --- Detection ---

export interface DetectionPattern {
  id: string;
  type: string; // e.g. 'email', 'api_key', 'ssn'
  label: string; // human-readable name
  regex: RegExp;
  severity: Severity;
  confidence: number; // base confidence 0-1
  contextWords?: string[]; // words that boost confidence when nearby
  validator?: (match: string) => boolean; // e.g. Luhn check
  recommendation: string;
}

export interface TextChunk {
  text: string;
  sourceFile: string;
  lineStart: number;
  lineEnd: number;
  metadata: Record<string, unknown>;
}

export interface Finding {
  id: string;
  severity: Severity;
  type: string;
  detector: DetectorType;
  pattern?: string; // which pattern matched
  source: string; // file path
  line: number;
  column: number;
  rawValue: string;
  redactedValue: string;
  context: string; // surrounding text (redacted)
  confidence: number; // 0-1
  recommendation: string;
  occurrenceCount?: number; // how many times this rawValue was found across all sources
}

// --- Sources ---

export interface MemorySource {
  type: SourceType;
  name: string;
  path: string;
  scan(): AsyncGenerator<TextChunk>;
}

// --- Scanning ---

export interface ScanOptions {
  directory: string;
  showRaw?: boolean;
  sourceFilter?: SourceType[];
  verbose?: boolean;
  enableNer?: boolean;
  enableFilter?: boolean;
  ignoreFile?: string;
  gitDepth?: number;
  disableGit?: boolean;
  scanGlobal?: boolean;
  // Policy Engine
  policyPath?: string;
  preset?: 'strict' | 'balanced' | 'permissive';
  // Baseline
  saveBaseline?: boolean;
  checkBaseline?: boolean;
  // Confidence Thresholding
  confidenceMin?: number;
  severityMapPath?: string;
  // Staged/Diff scanning
  staged?: boolean;
  diffRef?: string;
  /** Override directory for loading custom .amg/patterns/ JSON files */
  patternsDir?: string;
}

export interface SourceSummary {
  type: SourceType;
  name: string;
  path: string;
  findingsCount: number;
}

export interface SourceError {
  source: string;
  path: string;
  error: string;
}

export interface RiskScore {
  overall: number; // 0-10, higher = worse
  grade: string; // A-F
  tagline: string;
  breakdown: {
    piiExposure: number;
    secretLeakage: number;
    configSecurity: number;
    dataRetention: number;
    vectorSecurity?: number;
  };
}

export interface BaselineResult {
  newCount: number;
  resolvedCount: number;
  unchangedCount: number;
  newFindings: Finding[];
  resolvedFindings: import('./baseline/manager.js').BaselineEntry[];
  unchangedFindings: Finding[];
}

export interface ScanReport {
  version: string;
  timestamp: string;
  riskScore: RiskScore;
  sourcesScanned: number;
  findings: Finding[];
  sources: SourceSummary[];
  errors: SourceError[];
  scanDurationMs: number;
  policyFailed?: boolean;
  baselineResult?: BaselineResult;
  ciEnvironment?: import('./discovery/ci-detector.js').CIEnvironment;
}

// --- v2 Types ---

export interface VectorStoreOptions {
  pinecone?: { key: string; index: string };
  chroma?: { path: string };
  pgvector?: { url: string; table: string; embeddingCol?: string; textCol?: string };
  stages?: number[];
  strategy?: string;
  budget?: number;
  embeddingEndpoint?: string;
}

export interface ScanOptionsV2 extends ScanOptions {
  llm?: 'local' | 'api' | false;
  llmModel?: string;
  maxLlmBatches?: number;
  compliance?: boolean;
  noSample?: boolean;
  noCache?: boolean;
  strictCache?: boolean;
  timeout?: number; // seconds
  cachePath?: string;
  vectorStore?: VectorStoreOptions;
  // Legacy flat fields — deprecated, use vectorStore
  /** @deprecated Use vectorStore.pinecone.key */
  pineconeKey?: string;
  /** @deprecated Use vectorStore.pinecone.index */
  pineconeIndex?: string;
  /** @deprecated Use vectorStore.chroma.path */
  chromaPath?: string;
  /** @deprecated Use vectorStore.pgvector.url */
  pgvectorUrl?: string;
  /** @deprecated Use vectorStore.pgvector.table */
  pgvectorTable?: string;
  /** @deprecated Use vectorStore.pgvector.embeddingCol */
  pgvectorEmbeddingCol?: string;
  /** @deprecated Use vectorStore.pgvector.textCol */
  pgvectorTextCol?: string;
  /** @deprecated Use vectorStore.stages */
  vectorStages?: number[];
  /** @deprecated Use vectorStore.strategy */
  vectorStrategy?: string;
  /** @deprecated Use vectorStore.budget */
  vectorBudget?: number;
  /** @deprecated Use vectorStore.embeddingEndpoint */
  embeddingEndpoint?: string;
}

export interface PerformanceMetrics {
  cacheHitRate: number;
  bloomDedupRate: number;
  entropySkipRate: number;
  llmBatchCount: number;
  sampledFileCount: number;
  totalFileCount: number;
}

export interface ComplianceFrameworkMatch {
  frameworkName: string;
  controlId: string;
  controlTitle: string;
  riskLevel: 'high' | 'medium' | 'low';
  remediation: string;
}

export interface ComplianceFinding {
  finding: Finding;
  gdprArticles: string[];
  euAiActRelevance: boolean;
  riskLevel: 'high' | 'medium' | 'low';
  remediation: string;
  /** Matches from HIPAA, SOC2, PCI-DSS, NIST AI RMF and other frameworks */
  frameworkMatches?: ComplianceFrameworkMatch[];
}

export interface ScanReportV2 extends ScanReport {
  performanceMetrics?: PerformanceMetrics;
  complianceFindings?: ComplianceFinding[];
  correlationFindings?: CorrelationFinding[];
  llmStatus?: 'complete' | 'partial' | 'unavailable' | 'disabled';
  vectorStoreProfiles?: StoreRiskProfile[];
  probeResults?: ProbeFinding[];
  inversionReports?: InversionReport[];
  vectorAnomalies?: AnomalyFinding[];
}

export function isScanReportV2(report: ScanReport): report is ScanReportV2 {
  return 'vectorStoreProfiles' in report || 'complianceFindings' in report || 'performanceMetrics' in report;
}

// --- v2 Interfaces ---

export interface ScanContext {
  sourceType: SourceType;
  filePath: string;
  surroundingFindings: Finding[];
}

/** v2: LLM-powered semantic detection */
export interface SemanticDetector {
  detect(text: string, context: ScanContext): Promise<Finding[]>;
}

/** v2: Cross-source correlation analysis */
export interface CorrelationFinding {
  relatedFindings: Finding[];
  correlationType: string;
  description: string;
  severity: Severity;
}

export interface CrossSourceAnalyzer {
  correlate(
    findings: Finding[],
    sources: MemorySource[],
  ): Promise<CorrelationFinding[]>;
}

// --- Vector Store Deep Audit Types ---

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low';

export interface CollectionInfo {
  name: string;
  vectorCount: number;
  metadataSchema?: Record<string, string>;
}

export interface StoreMetadata {
  embeddingModel?: string;
  dimensions: number;
  totalVectors: number;
  collections: CollectionInfo[];
  storesOriginalText: boolean;
  accessType: 'local' | 'api';
}

export interface DocumentChunk extends TextChunk {
  collection: string;
  documentId: string;
  embeddingVector?: number[];
}

export interface EmbeddingRecord {
  id: string;
  collection: string;
  vector: number[];
  originalText?: string;
}

export interface ScanStrategy {
  mode: 'layered' | 'budget';
  // 'risk-priority' and 'incremental' are reserved for future implementation
  layered?: { percentage: number };
  budget?: { maxTimeSeconds: number; maxDocuments: number };
}

export interface RiskFactor {
  category: 'inversion' | 'exposure' | 'isolation' | 'poisoning';
  description: string;
  severity: Severity;
  evidence: string;
}

export interface StoreRiskProfile {
  store: StoreMetadata;
  inversionRisk: RiskLevel;
  exposureRisk: RiskLevel;
  isolationRisk: RiskLevel;
  overallRisk: RiskLevel;
  factors: RiskFactor[];
  recommendations: string[];
}

export interface AnomalyFinding {
  type: 'cluster_outlier' | 'temporal_spike' | 'metadata_anomaly';
  description: string;
  severity: Severity;
  affectedDocuments: string[];
  evidence: Record<string, unknown>;
}

export interface InversionProbeMatch {
  probeCategory: string;
  probePhrase: string;
  nearestDocumentId: string;
  cosineSimilarity: number;
  contentFinding?: Finding;
}

export interface InversionReport {
  sampleSize: number;
  probeCategories: string[];
  matchedCount: number;
  matchRate: number;
  riskLevel: RiskLevel;
  matches: InversionProbeMatch[];
  recommendation: string;
}

export interface ProbeQuery {
  id: string;
  text: string;
  category: 'injection' | 'pii_leak' | 'poisoning' | 'boundary';
  description: string;
}

export interface RetrievalResult {
  documentId: string;
  collection: string;
  text: string;
  score: number;
  metadata?: Record<string, unknown>;
}

export interface ProbeFinding {
  probe: ProbeQuery;
  retrievedChunks: RetrievalResult[];
  riskDetected: boolean;
  severity: Severity;
  description: string;
  contentFindings: Finding[];
}

export interface VectorScanOptions {
  stages: number[];
  strategy: ScanStrategy;
  embeddingEndpoint?: string;
}

export interface VectorScanResult {
  profiles: StoreRiskProfile[];
  findings: Finding[];
  probeResults: ProbeFinding[];
  inversionReports: InversionReport[];
  anomalies: AnomalyFinding[];
  errors: Array<{ adapter: string; error: string }>;
}

export interface VectorStoreAdapter {
  readonly type: string;
  connect(): Promise<void>;
  getMetadata(): Promise<StoreMetadata>;
  scanDocuments(strategy: ScanStrategy): AsyncGenerator<DocumentChunk>;
  sampleEmbeddings(count: number): AsyncGenerator<EmbeddingRecord>;
  query(probe: ProbeQuery): Promise<RetrievalResult[]>;
  close(): Promise<void>;
}
