import { createHash } from 'node:crypto';
import type { ScanReport, Finding, Severity } from '../types.js';
import { isScanReportV2 } from '../types.js';
import { VERSION } from '../version.js';

/** Stable fingerprint for SARIF dedup across runs */
function stableFingerprint(f: Finding): string {
  return createHash('sha256').update(`${f.type}:${f.source}:${f.line}:${f.rawValue}`).digest('hex').slice(0, 16);
}

const SARIF_SCHEMA =
  'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json';

type SarifLevel = 'error' | 'warning' | 'note' | 'none';

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: SarifLevel };
}

interface SarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string; uriBaseId: string };
    region?: { startLine: number };
  };
}

interface SarifResult {
  ruleId: string;
  level: SarifLevel;
  message: { text: string };
  locations: SarifLocation[];
  fingerprints: { primaryLocationLineHash: string };
}

interface SarifRun {
  tool: { driver: { name: string; version: string; informationUri: string; rules: SarifRule[] } };
  results: SarifResult[];
  properties?: Record<string, unknown>;
}

interface SarifLog {
  version: '2.1.0';
  $schema: string;
  runs: SarifRun[];
}

const SEVERITY_TO_LEVEL: Record<Severity, SarifLevel> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

function toLevel(severity: Severity): SarifLevel {
  return SEVERITY_TO_LEVEL[severity] ?? 'warning';
}

function extractRules(findings: Finding[]): SarifRule[] {
  const seen = new Set<string>();
  const rules: SarifRule[] = [];

  for (const finding of findings) {
    const ruleId = finding.pattern ?? finding.type;
    if (seen.has(ruleId)) continue;
    seen.add(ruleId);

    rules.push({
      id: ruleId,
      name: ruleId.replace(/[_-]/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
      shortDescription: { text: finding.recommendation },
      defaultConfiguration: { level: toLevel(finding.severity) },
    });
  }

  return rules;
}

function convertFindings(findings: Finding[]): SarifResult[] {
  return findings.map(finding => {
    const ruleId = finding.pattern ?? finding.type;
    const location: SarifLocation = {
      physicalLocation: {
        artifactLocation: {
          uri: finding.source,
          uriBaseId: '%SRCROOT%',
        },
        ...(finding.line > 0 ? { region: { startLine: finding.line } } : {}),
      },
    };

    return {
      ruleId,
      level: toLevel(finding.severity),
      message: { text: finding.recommendation },
      locations: [location],
      fingerprints: { primaryLocationLineHash: stableFingerprint(finding) },
    };
  });
}

export function renderSarifReport(report: ScanReport): string {
  const rules = extractRules(report.findings);
  const results = convertFindings(report.findings);

  const run: SarifRun = {
    tool: {
      driver: {
        name: 'agent-memory-guard',
        version: VERSION,
        informationUri: 'https://github.com/cisco-ai-defense/agent-memory-guard',
        rules,
      },
    },
    results,
  };

  // Attach vector store metadata when available
  if (isScanReportV2(report) && report.vectorStoreProfiles?.length) {
    run.properties = {
      vectorStoreProfiles: report.vectorStoreProfiles.map(p => ({
        overallRisk: p.overallRisk,
        inversionRisk: p.inversionRisk,
        totalVectors: p.store.totalVectors,
        dimensions: p.store.dimensions,
        recommendations: p.recommendations,
      })),
    };
  }

  const sarif: SarifLog = {
    version: '2.1.0',
    $schema: SARIF_SCHEMA,
    runs: [run],
  };

  return JSON.stringify(sarif, null, 2);
}
