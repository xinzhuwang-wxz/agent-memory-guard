import nlp from 'compromise';
import type { TextChunk, Finding, DetectorType } from '../types.js';

export class NerDetector {
  /**
   * Cascading model: only runs on chunks where regex found ZERO findings.
   * Extracts person names, organization names, and place names.
   */
  detect(chunk: TextChunk): Finding[] {
    const doc = nlp(chunk.text);
    const findings: Finding[] = [];

    // Person names
    const people = doc.people().out('array') as string[];
    for (const name of people) {
      this.findAllOccurrences(chunk, name, 'person_name', 'medium', 0.6,
        'Person name detected in agent memory. Consider if this PII needs to be stored.', findings);
    }

    // Organization names
    const orgs = doc.organizations().out('array') as string[];
    for (const org of orgs) {
      this.findAllOccurrences(chunk, org, 'organization', 'low', 0.5,
        'Organization name detected. May indicate business-sensitive context.', findings);
    }

    // Place names
    const places = doc.places().out('array') as string[];
    for (const place of places) {
      this.findAllOccurrences(chunk, place, 'place', 'low', 0.4,
        'Place name detected. Could be location PII if associated with a person.', findings);
    }

    return findings;
  }

  private findAllOccurrences(
    chunk: TextChunk, value: string, type: string,
    severity: 'medium' | 'low', confidence: number,
    recommendation: string, findings: Finding[],
  ): void {
    let idx = chunk.text.indexOf(value);
    while (idx !== -1) {
      findings.push(this.createFinding(chunk, value, idx, type, severity, confidence, recommendation));
      idx = chunk.text.indexOf(value, idx + value.length);
    }
  }

  private createFinding(
    chunk: TextChunk, value: string, index: number,
    type: string, severity: 'medium' | 'low', confidence: number,
    recommendation: string,
  ): Finding {
    const linesBeforeMatch = chunk.text.slice(0, index).split('\n').length - 1;
    const line = chunk.lineStart + linesBeforeMatch;
    const lastNewline = chunk.text.lastIndexOf('\n', index);
    const column = index - (lastNewline === -1 ? 0 : lastNewline + 1);

    const redacted = value.length <= 3 ? '***' : value.slice(0, 2) + '***';

    return {
      id: crypto.randomUUID(),
      severity,
      type,
      detector: 'ner' as DetectorType,
      source: chunk.sourceFile,
      line,
      column,
      rawValue: value,
      redactedValue: redacted,
      context: chunk.text.slice(Math.max(0, index - 30), Math.min(chunk.text.length, index + value.length + 30)),
      confidence,
      recommendation,
    };
  }
}
