import chalk from 'chalk';
import type { ScanReport, Finding, Severity } from '../types.js';
import type { AnonymizeMode } from '../anonymizer/strategies.js';
import { anonymize } from '../anonymizer/strategies.js';

const SEVERITY_COLORS: Record<Severity, (s: string) => string> = {
  critical: (s: string) => chalk.red.bold(s),
  high: (s: string) => chalk.red(s),
  medium: (s: string) => chalk.yellow(s),
  low: (s: string) => chalk.blue(s),
  info: (s: string) => chalk.gray(s),
};

const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
};

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const GRADE_COLORS: Record<string, (s: string) => string> = {
  A: (s: string) => chalk.green.bold(s),
  B: (s: string) => chalk.green(s),
  C: (s: string) => chalk.yellow(s),
  D: (s: string) => chalk.red(s),
  F: (s: string) => chalk.red.bold(s),
};

function formatFinding(f: Finding, showRaw: boolean, redactMode: AnonymizeMode = 'redact'): string {
  const value = showRaw ? f.rawValue : anonymize(f, redactMode);
  // Show last 2 path segments for brevity
  const parts = f.source.replace(/\\/g, '/').split('/');
  const relPath = parts.length > 2 ? parts.slice(-2).join('/') : parts.join('/');
  return `${f.type}: ${chalk.dim(`${relPath}:${f.line}`)} — ${SEVERITY_COLORS[f.severity](value)}`;
}

export function renderTerminalReport(
  report: ScanReport,
  options: { showRaw?: boolean; redactMode?: AnonymizeMode } = {},
): string {
  const lines: string[] = [];
  const { showRaw = false, redactMode = 'redact' } = options;

  const SEP = chalk.dim('  ' + '━'.repeat(50));

  // ── Header ──────────────────────────────────────────────
  lines.push('');
  lines.push(chalk.bold.cyan('  🔍 agent-memory-guard') + chalk.dim(` v${report.version}`));
  lines.push('');

  // ── Sources scanned ──────────────────────────────────────
  if (report.sources.length > 0) {
    lines.push(chalk.dim('  Sources scanned:'));
    for (const source of report.sources) {
      const hasFindings = source.findingsCount > 0;
      const icon = hasFindings ? chalk.yellow('⚠') : chalk.green('✓');
      const name = hasFindings ? chalk.white(source.name) : chalk.dim(source.name);
      const badge = hasFindings
        ? chalk.yellow(` (${source.findingsCount} finding${source.findingsCount !== 1 ? 's' : ''})`)
        : '';
      lines.push(`    ${icon} ${name}${badge}`);
    }
    lines.push('');
  }

  // ── Source errors ────────────────────────────────────────
  if (report.errors.length > 0) {
    lines.push(chalk.red('  Failed sources:'));
    for (const err of report.errors) {
      lines.push(chalk.red(`    ✗ ${err.source}: ${chalk.dim(err.error)}`));
    }
    lines.push('');
  }

  lines.push(SEP);
  lines.push('');

  // ── Findings ─────────────────────────────────────────────
  if (report.findings.length === 0) {
    lines.push(chalk.green.bold('  ✓ No sensitive data found'));
    lines.push(chalk.dim('  Your agent memory looks clean.'));
    lines.push('');
  } else {
    const icon = report.findings.some(f => f.severity === 'critical' || f.severity === 'high')
      ? chalk.red.bold('⚠️ ')
      : chalk.yellow('⚠ ');
    lines.push(`  ${icon}${chalk.bold(`FINDINGS: ${report.findings.length} issue${report.findings.length !== 1 ? 's' : ''} found`)}`);
    lines.push('');

    for (const severity of SEVERITY_ORDER) {
      const group = report.findings.filter(f => f.severity === severity);
      if (group.length === 0) continue;

      const colorFn = SEVERITY_COLORS[severity];
      const label = SEVERITY_LABELS[severity];
      lines.push(`  ${colorFn(label)} ${chalk.dim(`(${group.length})`)}`);

      for (let i = 0; i < group.length; i++) {
        const f = group[i]!;
        const isLast = i === group.length - 1;
        const connector = isLast ? chalk.dim('  └──') : chalk.dim('  ├──');
        lines.push(`${connector} ${formatFinding(f, showRaw, redactMode)}`);
      }
      lines.push('');
    }
  }

  lines.push(SEP);
  lines.push('');

  // ── Risk Score with visual bar ───────────────────────────
  const { riskScore } = report;
  const barFilled = Math.round(riskScore.overall);
  const barEmpty = 10 - barFilled;

  const barColorFn =
    riskScore.overall <= 2
      ? chalk.green
      : riskScore.overall <= 4
        ? chalk.yellow
        : riskScore.overall <= 6
          ? chalk.red
          : chalk.red.bold;

  const bar = barColorFn('█'.repeat(barFilled)) + chalk.dim('░'.repeat(barEmpty));
  const gradeColorFn = GRADE_COLORS[riskScore.grade] ?? ((s: string) => chalk.white(s));
  const scoreStr = chalk.bold(riskScore.overall.toFixed(1));

  lines.push(
    `  Risk Score: ${scoreStr} / 10  [${bar}]  Grade: ${gradeColorFn(riskScore.grade)}`,
  );
  lines.push(chalk.dim(`  ${riskScore.tagline}`));
  lines.push('');

  // ── Summary counts ────────────────────────────────────────
  const counts = SEVERITY_ORDER.map(s => {
    const count = report.findings.filter(f => f.severity === s).length;
    return count > 0 ? SEVERITY_COLORS[s](`${count} ${s}`) : null;
  }).filter((x): x is string => x !== null);

  if (counts.length > 0) {
    lines.push(`  ${counts.join(chalk.dim(' · '))}`);
  }

  const affected = report.sources.filter(s => s.findingsCount > 0).length;
  lines.push(
    chalk.dim(`  ${affected} source${affected !== 1 ? 's' : ''} affected out of ${report.sourcesScanned} scanned`),
  );
  lines.push(chalk.dim(`  Completed in ${report.scanDurationMs}ms`));
  lines.push('');

  // ── Tips ──────────────────────────────────────────────────
  if (report.findings.length > 0) {
    if (!showRaw) {
      lines.push(chalk.dim('  💡 Run with --show-raw to see unredacted values'));
    }
    lines.push(chalk.dim('  💡 Run with --json for CI integration'));
  }
  lines.push('');

  return lines.join('\n');
}
