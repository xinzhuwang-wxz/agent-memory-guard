export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type DetectorType = 'regex' | 'ner' | 'semantic';

export type SourceType =
  | 'agent-config'
  | 'memory-file'
  | 'chat-history'
  | 'tool-log'
  | 'mcp-config'
  | 'git-commit'
  | 'vector-chroma'
  | 'vector-pinecone';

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

export interface ScanOptionsV2 extends ScanOptions {
  llm?: 'local' | 'api' | false;
  llmModel?: string;
  maxLlmBatches?: number;
  pineconeKey?: string;
  pineconeIndex?: string;
  chromaPath?: string;
  compliance?: boolean;
  noSample?: boolean;
  noCache?: boolean;
  strictCache?: boolean;
  timeout?: number; // seconds
  cachePath?: string;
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
