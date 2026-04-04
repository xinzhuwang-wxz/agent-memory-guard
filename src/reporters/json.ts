import type { ScanReport, Finding } from '../types.js';
import type { AnonymizeMode } from '../anonymizer/strategies.js';
import { anonymize } from '../anonymizer/strategies.js';

function applyRedactMode(finding: Finding, mode: AnonymizeMode): Finding {
  const anonymized = anonymize(finding, mode);
  return {
    ...finding,
    rawValue: anonymized,
    context: finding.context.replaceAll(finding.rawValue, anonymized),
  };
}

export function renderJsonReport(
  report: ScanReport,
  options: { showRaw?: boolean; redactMode?: AnonymizeMode } = {},
): string {
  const output = { ...report };
  const mode = options.redactMode ?? 'redact';

  // Redact raw values unless --show-raw
  if (!options.showRaw) {
    output.findings = report.findings.map(f => applyRedactMode(f, mode));
  }

  return JSON.stringify(output, null, 2);
}
