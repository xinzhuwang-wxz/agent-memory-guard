import type { Finding, CorrelationFinding } from '../types.js';
import { SECRET_TYPES } from '../constants.js';

/** Find same PII appearing across multiple sources */
export function findCrossSourceCorrelations(findings: Finding[]): CorrelationFinding[] {
  const correlations: CorrelationFinding[] = [];

  // Group findings by rawValue across different sources
  const byValue = new Map<string, Finding[]>();
  for (const f of findings) {
    if (!isCorrelatable(f.type)) continue;
    const group = byValue.get(f.rawValue) ?? [];
    group.push(f);
    byValue.set(f.rawValue, group);
  }

  for (const [_value, group] of byValue) {
    const uniqueSources = new Set(group.map(f => f.source));
    if (uniqueSources.size < 2) continue;

    // Same PII in multiple sources = identity linkage
    correlations.push({
      relatedFindings: group,
      correlationType: 'identity-linkage',
      description: `${group[0]!.type} found in ${uniqueSources.size} different sources (${[...uniqueSources].map(s => s.split('/').pop()).join(', ')})`,
      severity: 'high',
    });
  }

  // Secret sprawl: same secret in config + chat/logs
  const secrets = findings.filter(f => isSecretType(f.type));
  const secretsByValue = new Map<string, Finding[]>();
  for (const s of secrets) {
    const group = secretsByValue.get(s.rawValue) ?? [];
    group.push(s);
    secretsByValue.set(s.rawValue, group);
  }

  for (const [_value, group] of secretsByValue) {
    const hasConfig = group.some(f => f.source.includes('config') || f.source.includes('settings') || f.source.includes('CLAUDE'));
    const hasHistory = group.some(f => f.source.includes('session') || f.source.includes('chat') || f.source.includes('log'));
    if (hasConfig && hasHistory) {
      correlations.push({
        relatedFindings: group,
        correlationType: 'secret-sprawl',
        description: `Secret found in both config and chat/log files — indicates uncontained leakage`,
        severity: 'critical',
      });
    }
  }

  return correlations;
}

function isCorrelatable(type: string): boolean {
  return ['email', 'phone', 'person_name', 'ssn', 'national_id'].includes(type);
}

function isSecretType(type: string): boolean {
  return SECRET_TYPES.has(type);
}
