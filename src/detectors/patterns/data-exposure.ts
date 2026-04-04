import type { DetectionPattern } from '../../types.js';

export const dataExposurePatterns: DetectionPattern[] = [
  // ── Hardcoded production IP addresses ─────────────────────────────────────────
  {
    id: 'data-exposure.production_ip',
    type: 'data_exposure',
    label: 'Hardcoded Production IP Address',
    // Matches dotted-decimal IPs that are NOT loopback/private ranges
    regex: /\b(?!(?:127\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|0\.0\.0\.0))(?:\d{1,3}\.){3}\d{1,3}\b/,
    severity: 'medium',
    confidence: 0.72,
    contextWords: ['server', 'host', 'ip', 'production', 'prod', 'endpoint', 'address', 'connect'],
    recommendation: 'Hardcoded production IP address in agent memory — use DNS hostnames or environment variables.',
  },

  // ── Database dump / backup file references ────────────────────────────────────
  {
    id: 'data-exposure.db_dump_file',
    type: 'data_exposure',
    label: 'Database Dump or Backup File Reference',
    regex: /\b[\w.\-/]+\.(?:sql|dump|bak|backup|dmp)\b/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['dump', 'backup', 'sql', 'database', 'restore', 'export', 'import'],
    recommendation: 'Database dump or backup file reference detected — verify this file does not contain sensitive data.',
  },

  // ── Core dump / heap dump references ─────────────────────────────────────────
  {
    id: 'data-exposure.core_heap_dump',
    type: 'data_exposure',
    label: 'Core Dump or Heap Dump Reference',
    regex: /(?:core\s+dump|heap\s*dump|heapdump|\.hprof|jvm\.pid\.?\d*\.hprof)\b/i,
    severity: 'high',
    confidence: 0.80,
    contextWords: ['core', 'heap', 'dump', 'crash', 'jvm', 'memory', 'analysis'],
    recommendation: 'Core or heap dump reference detected — these files often contain plaintext secrets and credentials.',
  },

  // ── Log files potentially containing credentials ──────────────────────────────
  {
    id: 'data-exposure.credential_log_path',
    type: 'data_exposure',
    label: 'Log File Path with Credential Context',
    regex: /(?:\/var\/log\/[^\s"']+|[\w.\-/]+\.log)\b.*(?:password|passwd|token|secret|key|credential)/i,
    severity: 'high',
    confidence: 0.80,
    contextWords: ['log', 'password', 'token', 'secret', 'key', 'credential', 'auth'],
    recommendation: 'Log file reference near credential keywords — logs should never contain plaintext credentials.',
  },

  // ── Stack traces with file system paths ──────────────────────────────────────
  {
    id: 'data-exposure.stack_trace_path',
    type: 'data_exposure',
    label: 'Stack Trace with File System Path',
    regex: /at\s+\w[\w.<>]*\s*\((?:\/[^\s)]+|\w:[^\s)]+):\d+:\d+\)/,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['at ', 'stack', 'trace', 'error', 'exception', 'thrown', 'thrown at'],
    recommendation: 'Stack trace with file system paths exposes directory structure. Sanitize errors before logging.',
  },

  // ── /var/log paths ────────────────────────────────────────────────────────────
  {
    id: 'data-exposure.var_log_path',
    type: 'data_exposure',
    label: 'System Log File Path Reference',
    regex: /\/var\/log\/[\w.\-/]+/,
    severity: 'medium',
    confidence: 0.75,
    contextWords: ['log', 'syslog', 'system', 'var', 'path', 'file'],
    recommendation: 'System log file path in agent memory — verify no sensitive data is leaked through log references.',
  },
];
