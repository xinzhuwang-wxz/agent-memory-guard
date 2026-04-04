import chalk from 'chalk';
import type { ComplianceFinding } from '../types.js';

export function renderComplianceReport(complianceFindings: ComplianceFinding[]): string {
  if (complianceFindings.length === 0) return chalk.green('\n  ✓ No compliance issues found.\n');

  const lines: string[] = [];
  lines.push('');
  lines.push(chalk.bold('  COMPLIANCE REPORT'));
  lines.push('');

  // Group by risk level
  const high = complianceFindings.filter(cf => cf.riskLevel === 'high');
  const medium = complianceFindings.filter(cf => cf.riskLevel === 'medium');
  const low = complianceFindings.filter(cf => cf.riskLevel === 'low');

  if (high.length > 0) {
    lines.push(chalk.red.bold(`  HIGH RISK (${high.length})`));
    for (const cf of high) {
      lines.push(`  ├── ${cf.finding.type}: ${chalk.dim(cf.finding.source)}`);
      lines.push(`  │   GDPR: ${cf.gdprArticles.join(', ') || 'N/A'}`);
      if (cf.euAiActRelevance) lines.push(`  │   EU AI Act: Relevant`);
      lines.push(`  │   ${chalk.dim(cf.remediation)}`);
    }
    lines.push('');
  }

  if (medium.length > 0) {
    lines.push(chalk.yellow(`  MEDIUM RISK (${medium.length})`));
    for (const cf of medium) {
      lines.push(`  ├── ${cf.finding.type}: ${chalk.dim(cf.finding.source)}`);
      lines.push(`  │   GDPR: ${cf.gdprArticles.join(', ') || 'N/A'}`);
    }
    lines.push('');
  }

  lines.push(chalk.dim(`  ${high.length} high · ${medium.length} medium · ${low.length} low compliance issues`));
  lines.push('');

  return lines.join('\n');
}
