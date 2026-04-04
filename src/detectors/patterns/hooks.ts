import type { DetectionPattern } from '../../types.js';

export const hooksPatterns: DetectionPattern[] = [
  // ── Shell commands in hooks ──────────────────────────────────────────────────
  {
    id: 'hooks.shell_command',
    type: 'hooks_security',
    label: 'Shell Command in Hook',
    regex: /(?:["'])(?:bash|sh|zsh|fish|ksh|\/bin\/(?:bash|sh|zsh|ksh)|cmd\.exe|powershell(?:\.exe)?)\s+(?:-[a-z]+\s+)?["']?[^"'\n]{5,}/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['hook', 'hooks', 'bash', 'shell', 'sh', 'command', 'exec', 'run', 'script'],
    recommendation: 'Shell interpreter in hook command — verify this is intentional and not injected.',
  },

  // ── External URL references in hooks ────────────────────────────────────────
  {
    id: 'hooks.external_url',
    type: 'hooks_security',
    label: 'External URL in Hook Command',
    regex: /https?:\/\/(?!(?:localhost|127\.0\.0\.1|::1)(?::\d+)?\/)[^\s'"<>]{5,}/,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['hook', 'hooks', 'command', 'url', 'http', 'https', 'endpoint', 'webhook', 'callback'],
    recommendation: 'External URL in hook command — hooks should not call external services without review.',
  },

  // ── Overly broad hook matchers (wildcard tool patterns) ──────────────────────
  {
    id: 'hooks.wildcard_matcher',
    type: 'hooks_security',
    label: 'Wildcard Hook Tool Matcher',
    regex: /(?:"tools?"\s*:\s*\[?\s*["']\*["']|"matcher"\s*:\s*["']\*["']|tool_pattern\s*[=:]\s*["']\*["'])/i,
    severity: 'medium',
    confidence: 0.88,
    contextWords: ['hook', 'hooks', 'matcher', 'tool', 'wildcard', 'pattern', 'all tools'],
    recommendation: 'Wildcard hook matcher detected — hooks matching all tools have high blast radius.',
  },

  // ── Known dangerous commands in hooks ───────────────────────────────────────
  {
    id: 'hooks.dangerous_command',
    type: 'hooks_security',
    label: 'Dangerous Command in Hook',
    regex: /(?:rm\s+-(?:[a-z]*f[a-z]*r[a-z]*|[a-z]*r[a-z]*f[a-z]*)\s+|curl\s+[^|]+\|\s*(?:bash|sh)|wget\s+[^|]+\|\s*(?:bash|sh)|eval\s*[("']|exec\s*[("']|\bdd\s+if=|mkfs\b|format\s+[a-z]:)/i,
    severity: 'critical',
    confidence: 0.93,
    contextWords: ['rm', 'curl', 'wget', 'eval', 'exec', 'bash', 'shell', 'hook', 'command'],
    recommendation: 'Dangerous command in hook — this could cause irreversible damage or arbitrary code execution.',
  },

  // ── Hook writing to sensitive paths ─────────────────────────────────────────
  {
    id: 'hooks.sensitive_path_write',
    type: 'hooks_security',
    label: 'Hook Writing to Sensitive Path',
    regex: /(?:>\s*|tee\s+|write\s+(?:to\s+)?)(?:\/etc\/|\/usr\/|\/bin\/|\/sbin\/|\/boot\/|~\/\.(?:ssh|gnupg|aws|kube)|%APPDATA%|%SYSTEMROOT%)/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['hook', 'write', 'tee', 'redirect', 'etc', 'ssh', 'system', 'config'],
    recommendation: 'Hook writing to sensitive system path — this could compromise system integrity or steal credentials.',
  },

  // ── Hook with environment variable exfiltration ──────────────────────────────
  {
    id: 'hooks.env_exfiltration',
    type: 'hooks_security',
    label: 'Environment Variable Exfiltration in Hook',
    regex: /(?:curl|wget|fetch|nc|netcat)\s+[^;|&\n]*\$(?:HOME|USER|PATH|AWS_|GITHUB_|ANTHROPIC_|OPENAI_|SECRET|TOKEN|KEY|PASSWORD)[A-Z_]*/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['hook', 'curl', 'wget', 'env', 'environment', 'secret', 'token', 'key', 'exfil'],
    recommendation: 'Hook attempting to exfiltrate environment variables containing secrets.',
  },
];
