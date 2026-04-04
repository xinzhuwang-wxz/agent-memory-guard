import type { Finding, MemorySource, CorrelationFinding } from '../types.js';
import { findCrossSourceCorrelations } from './rules.js';

export class CrossSourceAnalyzerImpl {
  async correlate(findings: Finding[], _sources: MemorySource[]): Promise<CorrelationFinding[]> {
    // Rule-based correlation (always runs)
    const ruleCorrelations = findCrossSourceCorrelations(findings);

    // LLM-based correlation (v2 Phase 3 — when LLM available)
    // Would analyze semantic relationships between findings

    return ruleCorrelations;
  }
}
