import type { DetectionPattern } from '../../types.js';

export const networkSecurityPatterns: DetectionPattern[] = [
  // ── Cloud metadata endpoint URLs ─────────────────────────────────────────────
  {
    id: 'network.cloud_metadata',
    type: 'ssrf_risk',
    label: 'Cloud Metadata Endpoint URL',
    regex: /169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200/,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['metadata', 'cloud', 'aws', 'gcp', 'azure', 'imds', 'iam'],
    recommendation: 'Cloud metadata endpoint in agent memory — if user-controlled, enables credential theft via SSRF.',
  },

  // ── Internal IP ranges used as targets ───────────────────────────────────────
  {
    id: 'network.internal_ip_target',
    type: 'ssrf_risk',
    label: 'Internal IP Address as Network Target',
    regex: /https?:\/\/(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:\/[^\s'"]*)?/,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['target', 'endpoint', 'url', 'host', 'server', 'connect', 'request'],
    recommendation: 'Internal IP address used as HTTP target — could indicate SSRF or unintended internal service exposure.',
  },

  // ── DNS rebinding / 0.0.0.0 patterns ─────────────────────────────────────────
  {
    id: 'network.dns_rebinding',
    type: 'ssrf_risk',
    label: 'DNS Rebinding or Wildcard Bind Address',
    regex: /(?:0\.0\.0\.0|[::])\s*(?:as\s+(?:host|target|server|bind)|[=:]\s*["']?(?:0\.0\.0\.0|::)["']?)/i,
    severity: 'high',
    confidence: 0.78,
    contextWords: ['bind', 'listen', 'host', '0.0.0.0', 'dns', 'rebind', 'server'],
    recommendation: 'Binding to 0.0.0.0 exposes services on all interfaces. Restrict to specific interfaces in production.',
  },

  // ── Open redirect via user-supplied URL params ────────────────────────────────
  {
    id: 'network.open_redirect',
    type: 'open_redirect',
    label: 'Open Redirect URL Parameter',
    regex: /[?&](?:redirect_url|return_to|next|redirect|returnUrl|redirectTo|callback_url)\s*=\s*https?:\/\//i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['redirect', 'return', 'next', 'callback', 'url', 'login', 'oauth'],
    recommendation: 'Open redirect parameter with absolute URL — validate against an allowlist of trusted domains.',
  },

  // ── SSRF via user-controlled URL in fetch/axios/http ─────────────────────────
  {
    id: 'network.ssrf_user_url',
    type: 'ssrf_risk',
    label: 'SSRF: User Input Passed to HTTP Client',
    regex: /(?:fetch|axios|got|http|https|request|superagent)\s*[.(].*(?:req\.|request\.|ctx\.|query\.|params\.|body\.)[^\s;,)]{3,}/i,
    severity: 'critical',
    confidence: 0.83,
    contextWords: ['fetch', 'axios', 'http', 'request', 'url', 'ssrf', 'proxy'],
    recommendation: 'User-controlled URL passed to HTTP client — validate against allowlist and block private IP ranges.',
  },

  // ── Webhook URL from user input ───────────────────────────────────────────────
  {
    id: 'network.unvalidated_webhook',
    type: 'ssrf_risk',
    label: 'Unvalidated Webhook URL from User Input',
    regex: /webhook[_\-]?url\s*[:=]\s*(?:req\.|request\.|ctx\.|body\.|query\.|params\.)/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['webhook', 'url', 'callback', 'notify', 'endpoint', 'ssrf'],
    recommendation: 'Accept webhook URLs from user input only after validating they point to HTTPS public endpoints.',
  },
];
