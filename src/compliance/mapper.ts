import type { Finding, ComplianceFinding, ComplianceFrameworkMatch } from '../types.js';
import { mapToGdpr } from './gdpr.js';
import { mapToEuAiAct } from './eu-ai-act.js';
import {
  COMPLIANCE_FRAMEWORKS,
  type FrameworkKey,
} from './frameworks.js';

export type { FrameworkKey };

/**
 * Map a list of findings to ComplianceFindings.
 *
 * @param findings   Raw scan findings.
 * @param frameworks Compliance framework keys to include in addition to GDPR/EU-AI-Act.
 *                   Defaults to all non-GDPR frameworks ('hipaa', 'soc2', 'pci-dss', 'nist').
 */
export function mapFindings(
  findings: Finding[],
  frameworks: FrameworkKey[] = ['hipaa', 'soc2', 'pci-dss', 'nist'],
): ComplianceFinding[] {
  const results: ComplianceFinding[] = [];

  // Resolve the requested framework objects (excluding 'gdpr' and 'all' special keys)
  const resolvedFrameworks = resolveFrameworks(frameworks);

  for (const finding of findings) {
    const gdpr = mapToGdpr(finding);
    const aiAct = mapToEuAiAct(finding);

    // Build extra framework matches
    const frameworkMatches: ComplianceFrameworkMatch[] = [];
    for (const fw of resolvedFrameworks) {
      for (const control of fw.controls) {
        if (control.findingTypes.includes(finding.type)) {
          frameworkMatches.push({
            frameworkName: fw.name,
            controlId: control.id,
            controlTitle: control.title,
            riskLevel: control.riskLevel,
            remediation: control.remediation,
          });
        }
      }
    }

    const hasMatch = gdpr || aiAct.relevant || frameworkMatches.length > 0;
    if (!hasMatch) continue;

    // Determine overall riskLevel (worst case across all matches)
    const allRiskLevels: Array<'high' | 'medium' | 'low'> = [
      ...(gdpr ? [gdpr.riskLevel] : []),
      ...frameworkMatches.map(m => m.riskLevel),
    ];
    const riskLevel = worstRiskLevel(allRiskLevels);

    // Primary remediation: prefer GDPR, then first framework match, then AI Act
    const remediation =
      gdpr?.remediation ??
      (frameworkMatches.length > 0 ? frameworkMatches[0]!.remediation : aiAct.rationale);

    results.push({
      finding,
      gdprArticles: gdpr?.articles ?? [],
      euAiActRelevance: aiAct.relevant,
      riskLevel,
      remediation,
      frameworkMatches: frameworkMatches.length > 0 ? frameworkMatches : undefined,
    });
  }

  return results;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function resolveFrameworks(keys: FrameworkKey[]) {
  const seen = new Set<string>();
  const result = [];
  for (const key of keys) {
    if (key === 'gdpr') continue; // handled by existing gdpr.ts
    if (key === 'all') {
      for (const fw of Object.values(COMPLIANCE_FRAMEWORKS)) {
        if (!seen.has(fw.name)) {
          seen.add(fw.name);
          result.push(fw);
        }
      }
    } else {
      const fw = COMPLIANCE_FRAMEWORKS[key];
      if (fw && !seen.has(fw.name)) {
        seen.add(fw.name);
        result.push(fw);
      }
    }
  }
  return result;
}

const RISK_ORDER: Record<'high' | 'medium' | 'low', number> = { high: 2, medium: 1, low: 0 };

function worstRiskLevel(levels: Array<'high' | 'medium' | 'low'>): 'high' | 'medium' | 'low' {
  if (levels.length === 0) return 'low';
  return levels.reduce((worst, cur) =>
    RISK_ORDER[cur] > RISK_ORDER[worst] ? cur : worst,
  );
}
