import type { Finding } from '../types.js';

export interface AnonymizedMapping {
  /** ISO timestamp when the mapping was created */
  createdAt: string;
  /** Map of anonymized value → original raw value */
  entries: Record<string, string>;
}

/**
 * Build a mapping from anonymized values back to original raw values.
 * Pass an `anonymizeFn` that converts a Finding to its anonymized string.
 *
 * The mapping is keyed by the anonymized value so authorized users can reverse it.
 */
export function buildMapping(
  findings: Finding[],
  anonymizeFn: (finding: Finding) => string,
): AnonymizedMapping {
  const entries: Record<string, string> = {};

  for (const finding of findings) {
    const anonymized = anonymizeFn(finding);
    // Only store if there's actual sensitive content to map back
    if (anonymized !== finding.rawValue) {
      entries[anonymized] = finding.rawValue;
    }
  }

  return {
    createdAt: new Date().toISOString(),
    entries,
  };
}
