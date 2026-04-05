import type { Severity, RiskLevel } from './types.js';

// Shared type classification sets — used by scoring.ts and correlation/rules.ts

// ---------------------------------------------------------------------------
// Severity / RiskLevel ordering helpers
// ---------------------------------------------------------------------------

/** Canonical severity ordering (ascending). Works for both Severity and RiskLevel. */
export const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

/** Numeric index for a severity level (higher = worse). */
export function severityIndex(s: Severity | RiskLevel): number {
  return SEVERITY_ORDER.indexOf(s as Severity);
}

/** Compare two severity levels. Returns negative if a < b, 0 if equal, positive if a > b. */
export function compareSeverity(a: Severity | RiskLevel, b: Severity | RiskLevel): number {
  return severityIndex(a) - severityIndex(b);
}

/** Return the highest severity/risk level from a list. */
export function maxSeverity<T extends Severity | RiskLevel>(levels: T[]): T {
  if (levels.length === 0) return 'low' as T;
  return levels.reduce((worst, cur) => compareSeverity(cur, worst) > 0 ? cur : worst);
}

/** Raise a risk level by one step (capped at critical). */
export function raiseSeverity<T extends Severity | RiskLevel>(current: T): T {
  const idx = severityIndex(current);
  return SEVERITY_ORDER[Math.min(idx + 1, SEVERITY_ORDER.length - 1)] as T;
}

/** Severity weight for risk score calculation (additive model, higher = worse) */
export const SEVERITY_WEIGHTS: Record<Severity, number> = {
  critical: 3.0,
  high: 1.5,
  medium: 0.5,
  low: 0.1,
  info: 0,
};

export const SECRET_TYPES = new Set([
  'api_key',
  'aws_access_key', 'aws_secret_key', 'openai_key', 'anthropic_key',
  'github_token', 'stripe_key', 'google_api_key', 'slack_token',
  'npm_token', 'private_key', 'bearer_token', 'jwt_token',
  'basic_auth_url', 'connection_string', 'generic_secret',
]);

export const PII_TYPES = new Set([
  'email', 'phone', 'ssn', 'credit_card', 'ip_address',
  'chinese_id', 'dob', 'person_name', 'organization', 'place',
  'passport', 'driver_license', 'iban', 'mac_address',
]);

export const CONFIG_TYPES = new Set([
  'mcp_credential', 'mcp_permission', 'prompt_injection',
  'hook_security', 'dangerous_command',
]);

export const VECTOR_SECURITY_TYPES = new Set([
  'rag_poisoning',
  'cluster_outlier',
  'temporal_spike',
  'metadata_anomaly',
  'probe_hit',
  'inversion_match',
  'isolation_failure',
]);
