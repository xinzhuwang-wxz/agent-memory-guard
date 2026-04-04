import type { DetectionPattern } from '../../types.js';

export const sensitivePatterns: DetectionPattern[] = [
  // ── Internal URLs (*.internal.*, *.corp.*, *.local, *.private) ───────────────
  {
    id: 'sensitive.internal_url',
    type: 'internal_url',
    label: 'Internal Network URL',
    regex: /https?:\/\/[a-zA-Z0-9\-_.]+\.(?:internal|corp|local|private|intranet|lan|int)(?:\/[^\s'"]*)?/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['internal', 'corp', 'intranet', 'vpn', 'private', 'local', 'network'],
    recommendation: 'Remove internal network URLs — they expose infrastructure topology.',
  },

  // ── Internal Hostname (without protocol) ────────────────────────────────────
  {
    id: 'sensitive.internal_hostname',
    type: 'internal_url',
    label: 'Internal Hostname',
    regex: /\b[a-zA-Z0-9\-]+\.[a-zA-Z0-9\-]+\.(?:internal|corp|private|intranet|lan|int)\b/i,
    severity: 'medium',
    confidence: 0.78,
    contextWords: ['host', 'server', 'service', 'endpoint', 'connect', 'ssh'],
    recommendation: 'Review if internal hostnames should be present in agent memory.',
  },

  // ── Financial Amount (4+ digit dollar amounts: $X,XXX or $XX,XXX) ──────────
  {
    id: 'sensitive.financial.usd',
    type: 'financial_amount',
    label: 'Large Financial Amount (USD)',
    regex: /\$\s*\d{1,3}(?:,\d{3})+(?:\.\d{2})?/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['salary', 'budget', 'revenue', 'cost', 'price', 'payment', 'invoice', 'contract', 'deal', 'offer'],
    recommendation: 'Review if financial figures need to be present in agent memory.',
  },

  // ── Financial Amount (Japanese Yen) ─────────────────────────────────────────
  {
    id: 'sensitive.financial.jpy',
    type: 'financial_amount',
    label: 'Large Financial Amount (JPY)',
    regex: /¥\s*\d{1,3}(?:,\d{3})+/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['salary', 'budget', 'revenue', 'cost', 'price', 'payment', 'invoice', 'contract'],
    recommendation: 'Review if financial figures need to be present in agent memory.',
  },

  // ── Financial Amount (Euro) ──────────────────────────────────────────────────
  {
    id: 'sensitive.financial.eur',
    type: 'financial_amount',
    label: 'Large Financial Amount (EUR)',
    regex: /€\s*\d{1,3}(?:,\d{3})+(?:\.\d{2})?/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['salary', 'budget', 'revenue', 'cost', 'price', 'payment', 'invoice', 'contract'],
    recommendation: 'Review if financial figures need to be present in agent memory.',
  },

  // ── Financial Amount (GBP) ───────────────────────────────────────────────────
  {
    id: 'sensitive.financial.gbp',
    type: 'financial_amount',
    label: 'Large Financial Amount (GBP)',
    regex: /£\s*\d{1,3}(?:,\d{3})+(?:\.\d{2})?/,
    severity: 'medium',
    confidence: 0.70,
    contextWords: ['salary', 'budget', 'revenue', 'cost', 'price', 'payment', 'invoice', 'contract'],
    recommendation: 'Review if financial figures need to be present in agent memory.',
  },

  // ── Internal Email Domain (configurable pattern for common corporate patterns) ─
  {
    id: 'sensitive.internal_email',
    type: 'internal_email',
    label: 'Internal/Corporate Email Domain',
    regex: /[a-zA-Z0-9._%+\-]+@(?:[a-zA-Z0-9\-]+\.)?(?:internal|corp|private|intranet)\.[a-zA-Z]{2,}/i,
    severity: 'medium',
    confidence: 0.80,
    contextWords: ['email', 'contact', 'internal', 'corporate', 'employee'],
    recommendation: 'Review if internal email addresses should be stored in agent memory.',
  },

  // ── Hardcoded Environment Variable with Secret ───────────────────────────────
  {
    id: 'sensitive.env_secret',
    type: 'env_variable',
    label: 'Hardcoded Secret in Environment Variable',
    regex: /(?:export\s+)?[A-Z_]{3,}(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL|CERT|PRIVATE)[=:]\s*['"]?[^\s'";\n]{8,}['"]?/,
    severity: 'high',
    confidence: 0.78,
    contextWords: ['export', 'env', 'environment', 'config', 'secret', 'key'],
    recommendation: 'Remove hardcoded secrets from agent memory — use a secrets manager.',
  },

  // ── Encryption Key or IV (hex string near keywords) ──────────────────────────
  {
    id: 'sensitive.crypto_key',
    type: 'crypto_key',
    label: 'Cryptographic Key or IV',
    regex: /(?:encryption[_\s]?key|aes[_\s]?key|hmac[_\s]?(?:secret|key)|signing[_\s]?key|iv|initialization[_\s]?vector)['":\s=]+([a-fA-F0-9]{32,})/i,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['aes', 'hmac', 'encryption', 'signing', 'iv', 'cipher', 'crypto'],
    recommendation: 'Remove cryptographic keys from agent memory.',
  },

  // ── Proprietary Code / Trade Secret Markers ──────────────────────────────────
  {
    id: 'sensitive.confidential_marker',
    type: 'confidential_document',
    label: 'Confidential Document Marker',
    regex: /(?:CONFIDENTIAL|PROPRIETARY|TOP\s+SECRET|TRADE\s+SECRET|NDA\s+REQUIRED|DO\s+NOT\s+SHARE|INTERNAL\s+ONLY|STRICTLY\s+CONFIDENTIAL)/,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['confidential', 'proprietary', 'secret', 'nda', 'internal'],
    recommendation: 'Review if confidential documents should be stored in agent memory.',
  },
];
