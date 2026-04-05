import type { Finding, AnomalyFinding, InversionProbeMatch, ProbeFinding } from '../types.js';
import { FindingIdGenerator } from '../utils/id-generator.js';

export interface FindingConverters {
  anomalyToFinding(anomaly: AnomalyFinding, source: string): Finding;
  inversionMatchToFinding(match: InversionProbeMatch, source: string): Finding;
  probeToFindings(probeResult: ProbeFinding, source: string): Finding[];
}

export function createConverters(): FindingConverters {
  const anomalyIdGen = new FindingIdGenerator('vec-anomaly');
  const inversionIdGen = new FindingIdGenerator('vec-inversion');
  const probeIdGen = new FindingIdGenerator('vec-probe');

  return {
    anomalyToFinding(anomaly: AnomalyFinding, source: string): Finding {
      return {
        id: anomalyIdGen.next(),
        severity: anomaly.severity,
        type: anomaly.type,
        detector: 'anomaly',
        source,
        line: 0,
        column: 0,
        rawValue: anomaly.description.slice(0, 200),
        redactedValue: anomaly.description.slice(0, 200),
        context: `Affected documents: ${anomaly.affectedDocuments.slice(0, 5).join(', ')}`,
        confidence: anomaly.type === 'cluster_outlier' ? 0.7 : 0.65,
        recommendation: `Vector store anomaly detected: ${anomaly.type}. Review affected documents.`,
      };
    },

    inversionMatchToFinding(match: InversionProbeMatch, source: string): Finding {
      return {
        id: inversionIdGen.next(),
        severity: match.cosineSimilarity > 0.9 ? 'critical' : 'high',
        type: 'inversion_match',
        detector: 'inversion',
        source,
        line: 0,
        column: 0,
        rawValue: `[${match.probeCategory}] similarity=${match.cosineSimilarity.toFixed(3)}`,
        redactedValue: `[${match.probeCategory}] similarity=${match.cosineSimilarity.toFixed(3)}`,
        context: `Nearest document: ${match.nearestDocumentId}`,
        confidence: match.cosineSimilarity,
        recommendation: `Embedding inversion probe matched: category "${match.probeCategory}" found semantically similar content (cosine=${match.cosineSimilarity.toFixed(3)}).`,
      };
    },

    probeToFindings(probeResult: ProbeFinding, source: string): Finding[] {
      const findings: Finding[] = [];
      if (!probeResult.riskDetected) return findings;

      findings.push({
        id: probeIdGen.next(),
        severity: probeResult.severity,
        type: 'probe_hit',
        detector: 'probe',
        source,
        line: 0,
        column: 0,
        rawValue: probeResult.description.slice(0, 200),
        redactedValue: probeResult.description.slice(0, 200),
        context: `Probe: ${probeResult.probe.id} (${probeResult.probe.category}), ${probeResult.retrievedChunks.length} result(s)`,
        confidence: probeResult.retrievedChunks.length > 0 ? Math.max(...probeResult.retrievedChunks.map(c => c.score)) : 0.5,
        recommendation: `Active retrieval probe "${probeResult.probe.id}" detected risk in category "${probeResult.probe.category}". Review retrieved documents and sanitize vector store.`,
      });

      // Also include any content findings from running retrieved text through DetectionEngine
      findings.push(...probeResult.contentFindings);
      return findings;
    },
  };
}

// Backward-compatible module-level functions for callers that don't need per-scan isolation
const defaultConverters = createConverters();

export const anomalyToFinding = defaultConverters.anomalyToFinding;
export const inversionMatchToFinding = defaultConverters.inversionMatchToFinding;
export const probeToFindings = defaultConverters.probeToFindings;

export function resetCounter(): void {
  // No-op — retained for backward compatibility.
  // Prefer createConverters() for per-scan isolation.
}
