import { stat } from 'node:fs/promises';
import type { TextChunk, Finding, Severity } from '../types.js';

// Six months in milliseconds
const SIX_MONTHS_MS = 6 * 30 * 24 * 60 * 60 * 1000;

// Finding types considered API keys / secrets
const API_KEY_TYPES = new Set([
  'api_key',
  'secret_key',
  'access_token',
  'auth_token',
  'github_token',
  'aws_key',
  'openai_key',
  'anthropic_key',
  'mcp_credential',
  'private_key',
  'password',
]);

// Finding types considered PII (person names / contact info)
const PERSON_PII_TYPES = new Set([
  'person_name',
  'full_name',
  'email_address',
  'phone_number',
]);

export class MemoryScopeDetector {
  /**
   * Adjust findings based on memory file scope (metadata.type).
   * Returns new Finding objects — does not mutate the input array.
   */
  adjustFindings(chunk: TextChunk, findings: Finding[]): Finding[] {
    const memoryType = chunk.metadata['type'] as string | undefined;
    if (!memoryType) return findings;

    return findings.map(finding => {
      // project memory with API keys → boost severity to critical
      if (memoryType === 'project' && API_KEY_TYPES.has(finding.type)) {
        return this._adjustSeverity(finding, 'critical', 'API key found in project-scoped memory file — high risk of credential leakage.');
      }

      // user memory with person names → lower severity (expected)
      if (memoryType === 'user' && PERSON_PII_TYPES.has(finding.type)) {
        return this._adjustSeverity(finding, 'info', 'Person name in user-scoped memory — expected PII context.');
      }

      // feedback memory with code — check for hardcoded secrets (re-label if detected)
      if (memoryType === 'feedback' && API_KEY_TYPES.has(finding.type)) {
        return this._adjustSeverity(finding, 'high', 'Hardcoded secret found in feedback memory — review for accidental credential capture.');
      }

      return finding;
    });
  }

  /**
   * Detect stale memory files (mtime > 6 months ago) and return a finding.
   * Async because it reads file mtime.
   */
  async detectStale(chunk: TextChunk): Promise<Finding[]> {
    try {
      const stats = await stat(chunk.sourceFile);
      const ageMs = Date.now() - stats.mtimeMs;
      if (ageMs > SIX_MONTHS_MS) {
        const finding: Finding = {
          id: crypto.randomUUID(),
          severity: 'low',
          type: 'stale_memory',
          detector: 'regex',
          pattern: 'memory-scope',
          source: chunk.sourceFile,
          line: 1,
          column: 0,
          rawValue: chunk.sourceFile,
          redactedValue: chunk.sourceFile,
          context: `Memory file has not been updated in over 6 months (last modified: ${new Date(stats.mtimeMs).toISOString().slice(0, 10)}).`,
          confidence: 0.9,
          recommendation: 'Review and update or remove this stale memory file to prevent outdated context from influencing agent behavior.',
        };
        return [finding];
      }
    } catch {
      // File stat failed — skip
    }
    return [];
  }

  /**
   * Synchronous detect entry point that only applies scope-based severity adjustment.
   * Call detectStale separately when async is available.
   */
  detect(_chunk: TextChunk): Finding[] {
    // Scope adjustment only — stale detection requires async (use detectStale)
    return [];
  }

  private _adjustSeverity(finding: Finding, severity: Severity, recommendation: string): Finding {
    return { ...finding, severity, recommendation };
  }
}
