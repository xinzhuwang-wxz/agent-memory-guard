import type { DetectionPattern } from '../../types.js';

export const authSecurityPatterns: DetectionPattern[] = [
  // ── Hardcoded passwords in config ────────────────────────────────────────────
  {
    id: 'auth.hardcoded_password',
    type: 'auth_credential',
    label: 'Hardcoded Password in Config',
    regex: /(?:password|passwd|pwd)\s*[=:]\s*["'][^"'\s]{3,}["']/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['password', 'passwd', 'pwd', 'credentials', 'config', 'login'],
    recommendation: 'Remove hardcoded passwords — load from environment variables or a secrets manager.',
  },

  // ── JWT secret in source code ─────────────────────────────────────────────────
  {
    id: 'auth.jwt_secret',
    type: 'auth_credential',
    label: 'JWT Secret in Source Code',
    regex: /(?:jwt[_\-]?secret|JWT[_\-]?SECRET)\s*[=:]\s*["'][^"'\s]{8,}["']/i,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['jwt', 'secret', 'token', 'sign', 'verify'],
    recommendation: 'Move JWT secret to environment variables. Never hardcode signing keys in source.',
  },

  // ── Weak crypto: MD5/SHA1 used for passwords ──────────────────────────────────
  {
    id: 'auth.weak_password_hash',
    type: 'weak_crypto',
    label: 'Weak Password Hashing (MD5 or SHA-1)',
    regex: /(?:createHash|hashlib\.)\s*\(\s*['"](?:md5|sha1)['"]\s*\).*(?:password|passwd)/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['hash', 'password', 'md5', 'sha1', 'digest', 'crypto'],
    recommendation: 'MD5 and SHA-1 are not suitable for password hashing. Use bcrypt, scrypt, or argon2.',
  },

  // ── MD5 used anywhere (general weak crypto) ──────────────────────────────────
  {
    id: 'auth.weak_crypto_md5',
    type: 'weak_crypto',
    label: 'Weak Cryptography: MD5',
    regex: /createHash\s*\(\s*['"]md5['"]\s*\)/i,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['hash', 'md5', 'checksum', 'digest', 'crypto'],
    recommendation: 'MD5 is cryptographically broken. Use SHA-256 or SHA-3 for integrity checks.',
  },

  // ── SHA-1 used anywhere (general weak crypto) ─────────────────────────────────
  {
    id: 'auth.weak_crypto_sha1',
    type: 'weak_crypto',
    label: 'Weak Cryptography: SHA-1',
    regex: /createHash\s*\(\s*['"]sha1['"]\s*\)/i,
    severity: 'medium',
    confidence: 0.85,
    contextWords: ['hash', 'sha1', 'checksum', 'digest', 'crypto'],
    recommendation: 'SHA-1 is collision-prone. Use SHA-256 or SHA-3.',
  },

  // ── Default credentials (admin/admin, root/root, test/test) ──────────────────
  {
    id: 'auth.default_credentials',
    type: 'auth_credential',
    label: 'Default Credentials',
    regex: /(?:username|user|login)\s*[=:]\s*["'](?:admin|root|test|guest|user|default)["']\s*[,;]?\s*(?:password|passwd|pwd)\s*[=:]\s*["'](?:admin|root|test|guest|password|123456|default)["']/i,
    severity: 'critical',
    confidence: 0.93,
    contextWords: ['admin', 'root', 'test', 'default', 'credentials', 'login'],
    recommendation: 'Default credentials found — change immediately and do not store in agent memory.',
  },

  // ── Session tokens in URLs ────────────────────────────────────────────────────
  {
    id: 'auth.token_in_url',
    type: 'auth_credential',
    label: 'Session Token or Auth Token in URL',
    regex: /https?:\/\/[^\s"']*[?&](?:token|session|auth|api_key|apikey|access_token|jwt)=[^\s"'&]{8,}/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['token', 'session', 'auth', 'url', 'redirect', 'callback'],
    recommendation: 'Session tokens in URLs are logged in server logs and browser history. Use headers or POST body.',
  },

  // ── TLS certificate verification disabled ────────────────────────────────────
  {
    id: 'auth.tls_verification_disabled',
    type: 'tls_security',
    label: 'TLS Certificate Verification Disabled',
    regex: /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0['"]?|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['tls', 'ssl', 'certificate', 'https', 'verify', 'reject'],
    recommendation: 'Disabling TLS verification exposes connections to MITM attacks. Use proper CA certificates.',
  },
];
