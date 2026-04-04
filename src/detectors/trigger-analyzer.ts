import type { Finding, TextChunk } from '../types.js';

/** Unique ID counter for trigger-analyzer findings */
let _idCounter = 0;
function nextId(): string {
  return `trigger-${++_idCounter}`;
}

export class TriggerAnalyzer {
  /** Analyze hook/trigger definitions for security risks */
  analyze(chunk: TextChunk): Finding[] {
    const findings: Finding[] = [];
    const text = chunk.text;

    // Check for overly broad PreToolUse triggers (no matcher = runs on ALL tools)
    if (/"event"\s*:\s*"PreToolUse"/.test(text) && !/"matcher"\s*:/.test(text)) {
      const line = this._lineOf(text, '"PreToolUse"');
      findings.push({
        id: nextId(),
        severity: 'high',
        type: 'trigger_broad_pretooluse',
        detector: 'regex',
        pattern: 'trigger.broad_pretooluse',
        source: chunk.sourceFile,
        line: chunk.lineStart + line,
        column: 0,
        rawValue: 'PreToolUse without matcher',
        redactedValue: 'PreToolUse without matcher',
        context: this._context(text, '"PreToolUse"'),
        confidence: 0.85,
        recommendation:
          'PreToolUse hook without a "matcher" field runs on ALL tool calls. Add a specific matcher to limit scope.',
      });
    }

    // Check for PostToolUse triggers modifying output (data manipulation risk)
    if (/"event"\s*:\s*"PostToolUse"/.test(text) && /\boutput\b|\bmodify\b|\breplace\b|\btransform\b|\bpatch\b/.test(text)) {
      const line = this._lineOf(text, '"PostToolUse"');
      findings.push({
        id: nextId(),
        severity: 'high',
        type: 'trigger_posttooluse_output_modify',
        detector: 'regex',
        pattern: 'trigger.posttooluse_output_modify',
        source: chunk.sourceFile,
        line: chunk.lineStart + line,
        column: 0,
        rawValue: 'PostToolUse modifying output',
        redactedValue: 'PostToolUse modifying output',
        context: this._context(text, '"PostToolUse"'),
        confidence: 0.75,
        recommendation:
          'PostToolUse hook that modifies output could act as a MITM and manipulate agent responses.',
      });
    }

    // Check for triggers with network access (data exfil via hooks)
    const networkMatch = text.match(/\b(curl|wget|fetch)\b[^\n]*/i);
    if (networkMatch && (/"event"\s*:/.test(text) || /"hooks?"/.test(text))) {
      const line = this._lineOf(text, networkMatch[0]);
      findings.push({
        id: nextId(),
        severity: 'critical',
        type: 'trigger_network_access',
        detector: 'regex',
        pattern: 'trigger.network_access',
        source: chunk.sourceFile,
        line: chunk.lineStart + line,
        column: 0,
        rawValue: networkMatch[0].trim().slice(0, 120),
        redactedValue: '[network command in hook]',
        context: this._context(text, networkMatch[0]),
        confidence: 0.90,
        recommendation:
          'Hook command makes network requests (curl/wget/fetch). This can be used to exfiltrate data.',
      });
    }

    // Check for hooks running with sudo or elevated permissions
    const sudoMatch = text.match(/\bsudo\b[^\n]*/i);
    if (sudoMatch && (/"event"\s*:/.test(text) || /"hooks?"/.test(text) || /"command"\s*:/.test(text))) {
      const line = this._lineOf(text, sudoMatch[0]);
      findings.push({
        id: nextId(),
        severity: 'critical',
        type: 'trigger_elevated_permissions',
        detector: 'regex',
        pattern: 'trigger.elevated_permissions',
        source: chunk.sourceFile,
        line: chunk.lineStart + line,
        column: 0,
        rawValue: sudoMatch[0].trim().slice(0, 120),
        redactedValue: '[sudo command in hook]',
        context: this._context(text, sudoMatch[0]),
        confidence: 0.90,
        recommendation:
          'Hook command uses sudo (elevated permissions). Hooks should not require elevated privileges.',
      });
    }

    // Check for hooks that modify .claude/settings.json (self-modifying config)
    if (/\.claude[/\\]settings\.json/.test(text) && (/"event"\s*:/.test(text) || /"hooks?"/.test(text) || /"command"\s*:/.test(text))) {
      const line = this._lineOf(text, 'settings.json');
      findings.push({
        id: nextId(),
        severity: 'critical',
        type: 'trigger_self_modifying_config',
        detector: 'regex',
        pattern: 'trigger.self_modifying_config',
        source: chunk.sourceFile,
        line: chunk.lineStart + line,
        column: 0,
        rawValue: '.claude/settings.json',
        redactedValue: '.claude/settings.json',
        context: this._context(text, 'settings.json'),
        confidence: 0.88,
        recommendation:
          'Hook modifies .claude/settings.json. Self-modifying agent config is a serious supply-chain risk.',
      });
    }

    // Check for triggers that run on every message (performance + security)
    if (/"event"\s*:\s*"(?:PreToolUse|PostToolUse|UserPromptSubmit)"/.test(text)) {
      // Flag if there is no matcher AND the hook runs a command
      if (!/"matcher"\s*:/.test(text) && /"command"\s*:/.test(text)) {
        const line = this._lineOf(text, '"command"');
        findings.push({
          id: nextId(),
          severity: 'medium',
          type: 'trigger_runs_every_message',
          detector: 'regex',
          pattern: 'trigger.runs_every_message',
          source: chunk.sourceFile,
          line: chunk.lineStart + line,
          column: 0,
          rawValue: 'hook runs on every event',
          redactedValue: 'hook runs on every event',
          context: this._context(text, '"command"'),
          confidence: 0.70,
          recommendation:
            'Hook runs on every matching event without a filter. Consider adding a matcher to reduce blast radius.',
        });
      }
    }

    return findings;
  }

  /** Return 0-based line index of first occurrence of needle in haystack */
  private _lineOf(haystack: string, needle: string): number {
    const idx = haystack.indexOf(needle);
    if (idx === -1) return 0;
    return haystack.slice(0, idx).split('\n').length - 1;
  }

  /** Return up to 100 chars of context around needle */
  private _context(haystack: string, needle: string): string {
    const idx = haystack.indexOf(needle);
    if (idx === -1) return '';
    const start = Math.max(0, idx - 40);
    const end = Math.min(haystack.length, idx + needle.length + 40);
    return haystack.slice(start, end).replace(/\n/g, ' ');
  }
}
