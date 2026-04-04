import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Finding, Severity } from '../types.js';
import { PRESETS } from './presets.js';

export interface PolicyConfig {
  minimumSeverity?: Severity;
  failOn?: Severity[];
  ignoreRules?: string[];
  ignoreFiles?: string[];
  severityOverrides?: Record<string, Severity>;
  requiredDetectors?: string[];
  preset?: 'strict' | 'balanced' | 'permissive';
}

const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

function severityIndex(s: Severity): number {
  return SEVERITY_ORDER.indexOf(s);
}

export class PolicyEngine {
  private resolved: PolicyConfig;

  constructor(config: PolicyConfig) {
    // Merge preset (if any) with explicit config — explicit fields win
    const preset = config.preset ? PRESETS[config.preset] : PRESETS.balanced;
    this.resolved = { ...preset, ...config };
  }

  static async load(directory: string): Promise<PolicyEngine> {
    // Try .amg.policy.json first
    const jsonPath = join(directory, '.amg.policy.json');
    try {
      const raw = await readFile(jsonPath, 'utf8');
      const config = JSON.parse(raw) as PolicyConfig;
      return new PolicyEngine(config);
    } catch {
      // fall through
    }

    // Try .amg-policy.json (alternate naming)
    const altPath = join(directory, '.amg-policy.json');
    try {
      const raw = await readFile(altPath, 'utf8');
      const config = JSON.parse(raw) as PolicyConfig;
      return new PolicyEngine(config);
    } catch {
      // fall through
    }

    // Default: balanced preset
    return new PolicyEngine({ preset: 'balanced' });
  }

  applyToFindings(findings: Finding[]): Finding[] {
    let result = [...findings];

    // Apply severity overrides
    if (this.resolved.severityOverrides) {
      const overrides = this.resolved.severityOverrides;
      result = result.map(f => {
        const override = overrides[f.type];
        return override !== undefined ? { ...f, severity: override } : f;
      });
    }

    // Apply ignoreRules (suppress by pattern id stored in finding.pattern)
    if (this.resolved.ignoreRules && this.resolved.ignoreRules.length > 0) {
      const ignored = new Set(this.resolved.ignoreRules);
      result = result.filter(f => !f.pattern || !ignored.has(f.pattern));
    }

    // Apply ignoreFiles (suppress by source path — simple substring match)
    if (this.resolved.ignoreFiles && this.resolved.ignoreFiles.length > 0) {
      const ignoredFiles = this.resolved.ignoreFiles;
      result = result.filter(f => !ignoredFiles.some(pattern => f.source.includes(pattern)));
    }

    // Filter by minimumSeverity
    if (this.resolved.minimumSeverity) {
      const minIdx = severityIndex(this.resolved.minimumSeverity);
      result = result.filter(f => severityIndex(f.severity) >= minIdx);
    }

    return result;
  }

  shouldFail(findings: Finding[]): boolean {
    const failOn = this.resolved.failOn;
    if (!failOn || failOn.length === 0) return false;
    const failSet = new Set(failOn);
    return findings.some(f => failSet.has(f.severity));
  }
}
