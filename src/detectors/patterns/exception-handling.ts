import type { DetectionPattern } from '../../types.js';

export const exceptionHandlingPatterns: DetectionPattern[] = [
  // ── Empty catch block ─────────────────────────────────────────────────────────
  {
    id: 'exception.empty_catch_block',
    type: 'exception_handling',
    label: 'Empty Catch Block',
    regex: /catch\s*\(\s*\w*\s*\)\s*\{\s*\}/,
    severity: 'medium',
    confidence: 0.90,
    contextWords: ['catch', 'error', 'exception', 'try', 'silent', 'swallow'],
    recommendation: 'Empty catch blocks silently swallow errors. At minimum, log the error or rethrow it for proper handling.',
  },

  // ── Broad exception catching: catch (Exception e) / except Exception ──────────
  {
    id: 'exception.broad_exception_catch',
    type: 'exception_handling',
    label: 'Overly Broad Exception Catch',
    regex: /catch\s*\(\s*(?:Exception|BaseException|Throwable|Error)\s+\w+\s*\)|except\s+Exception(?:\s+as\s+\w+)?\s*:/i,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['catch', 'exception', 'throwable', 'broad', 'base', 'error'],
    recommendation: 'Catching the base Exception/Error type masks unexpected errors. Catch specific exception types and handle them individually.',
  },

  // ── Sensitive data in error messages ─────────────────────────────────────────
  {
    id: 'exception.sensitive_data_in_error',
    type: 'exception_handling',
    label: 'Sensitive Data in Error Message',
    regex: /(?:throw\s+new\s+\w*Error|raise\s+\w*Error|console\.error|logger\.\w+)\s*\([^)]*(?:password|passwd|secret|api[_\-]?key|token|credential)[^)]*\)/i,
    severity: 'medium',
    confidence: 0.82,
    contextWords: ['error', 'throw', 'raise', 'password', 'secret', 'key', 'token', 'log'],
    recommendation: 'Sensitive field names or values in error messages can leak credentials via logs or error responses. Redact sensitive data before logging.',
  },

  // ── Async function without try/catch or .catch() ──────────────────────────────
  {
    id: 'exception.async_no_error_handling',
    type: 'exception_handling',
    label: 'Async Function Without Error Handling',
    regex: /async\s+function\s+\w+\s*\([^)]*\)\s*\{(?![\s\S]*try\s*\{)(?![\s\S]*\.catch\s*\()(?:[^}]|\{[^}]*\}){20,}\}/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['async', 'await', 'promise', 'try', 'catch', 'error', 'unhandled'],
    recommendation: 'Async functions without try/catch or .catch() produce unhandled promise rejections. Wrap async logic in try/catch or use a global error handler.',
  },

  // ── Stack trace with file paths exposed in output ────────────────────────────
  {
    id: 'exception.stack_trace_exposure',
    type: 'exception_handling',
    label: 'Stack Trace File Path Exposure',
    regex: /(?:at\s+\w[\w.]*\s+\()(?:[A-Za-z]:[\\/]|\/(?:home|usr|var|opt|srv|app|Users)\/)[^\s)]+\.(?:js|ts|py|rb|java|cs|go)\s*:\d+/,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['at', 'stack', 'trace', 'error', 'path', 'file', 'line'],
    recommendation: 'Stack traces containing absolute file paths expose server directory structure. Strip paths before returning errors to clients.',
  },
];
