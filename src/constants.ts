import type { Severity } from './types.js';

// Shared type classification sets — used by scoring.ts and correlation/rules.ts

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
