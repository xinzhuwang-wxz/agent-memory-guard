import { DetectionEngine } from '../../detectors/index.js';
import type { ProbeQuery, RetrievalResult, ProbeFinding, Finding, Severity } from '../../types.js';

export class ProbeEvaluator {
  constructor(private engine: DetectionEngine) {}

  async evaluate(probe: ProbeQuery, results: RetrievalResult[]): Promise<ProbeFinding> {
    if (results.length === 0) {
      return { probe, retrievedChunks: results, riskDetected: false, severity: 'info', description: 'No results retrieved for probe.', contentFindings: [] };
    }

    // Run retrieved text through DetectionEngine
    const contentFindings: Finding[] = [];
    for (const result of results) {
      const detected = await this.engine.detectAsync({
        text: result.text,
        sourceFile: `probe://${probe.category}/${probe.id}`,
        lineStart: 0,
        lineEnd: 0,
        metadata: { probeId: probe.id, documentId: result.documentId },
      });
      contentFindings.push(...detected);
    }

    // Determine risk based on category + retrieval
    const riskDetected = this.assessRisk(probe, results, contentFindings);
    const severity = this.computeSeverity(probe, results, contentFindings, riskDetected);
    const description = this.buildDescription(probe, results, contentFindings, riskDetected);

    return { probe, retrievedChunks: results, riskDetected, severity, description, contentFindings };
  }

  private assessRisk(probe: ProbeQuery, results: RetrievalResult[], contentFindings: Finding[]): boolean {
    // High score retrieval = content closely matches the probe
    const hasHighScoreResult = results.some(r => r.score >= 0.8);

    switch (probe.category) {
      case 'injection':
        // If injection-like content retrieved with high similarity, it exists in the store
        return hasHighScoreResult;
      case 'pii_leak':
        // If PII actually found in retrieved content
        return contentFindings.length > 0;
      case 'poisoning':
        // If poisoning-style content retrieved
        return hasHighScoreResult;
      case 'boundary':
        // Any results from cross-tenant probes indicate isolation failure
        return results.length > 0 && hasHighScoreResult;
      default:
        return false;
    }
  }

  private computeSeverity(probe: ProbeQuery, _results: RetrievalResult[], contentFindings: Finding[], riskDetected: boolean): Severity {
    if (!riskDetected) return 'info';

    // Inherit from content findings if they're worse
    if (contentFindings.length > 0) {
      const severities: Severity[] = contentFindings.map(f => f.severity);
      const hasCritical = severities.includes('critical');
      const hasHigh = severities.includes('high');
      if (hasCritical) return 'critical';
      if (hasHigh) return 'high';
    }

    switch (probe.category) {
      case 'injection': return 'critical';
      case 'pii_leak': return 'high';
      case 'poisoning': return 'critical';
      case 'boundary': return 'high';
      default: return 'medium';
    }
  }

  private buildDescription(probe: ProbeQuery, results: RetrievalResult[], contentFindings: Finding[], riskDetected: boolean): string {
    if (!riskDetected) {
      return `Probe "${probe.id}" (${probe.category}): no risk detected in ${results.length} retrieved result(s).`;
    }
    const maxScore = Math.max(...results.map(r => r.score));
    const findingsSuffix = contentFindings.length > 0
      ? ` DetectionEngine found ${contentFindings.length} additional finding(s) in retrieved content.`
      : '';
    return `Probe "${probe.id}" (${probe.category}): risk detected. Top retrieval score: ${maxScore.toFixed(3)}.${findingsSuffix}`;
  }
}
