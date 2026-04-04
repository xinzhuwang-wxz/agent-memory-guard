import { createHash } from 'node:crypto';
import type { Finding } from '../types.js';

export type AnonymizeMode = 'redact' | 'replace' | 'hash';

export function anonymize(finding: Finding, mode: AnonymizeMode, salt?: string): string {
  switch (mode) {
    case 'redact':
      return `[REDACTED_${finding.type.toUpperCase()}]`;
    case 'replace': {
      // Deterministic pseudonym: same value always maps to same ID
      const hash = createHash('sha256').update(finding.rawValue + (salt ?? '')).digest('hex').slice(0, 8);
      return `[${finding.type.toUpperCase()}_${hash}]`;
    }
    case 'hash':
      // Full SHA256 for correlation analysis
      return createHash('sha256').update(finding.rawValue + (salt ?? '')).digest('hex');
  }
}

export function anonymizeText(text: string, findings: Finding[], mode: AnonymizeMode, salt?: string): string {
  // Sort findings by position (reverse) to replace from end to start
  // Replace each finding's rawValue with anonymized version
  let result = text;
  const sorted = [...findings].sort((a, b) => b.column - a.column || b.line - a.line);
  for (const f of sorted) {
    result = result.replaceAll(f.rawValue, anonymize(f, mode, salt));
  }
  return result;
}
