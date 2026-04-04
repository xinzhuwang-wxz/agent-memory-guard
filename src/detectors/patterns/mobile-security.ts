import type { DetectionPattern } from '../../types.js';

export const mobileSecurityPatterns: DetectionPattern[] = [
  // ── Hardcoded production API endpoint ─────────────────────────────────────────
  {
    id: 'mobile-security.hardcoded_api_endpoint',
    type: 'mobile_security',
    label: 'Hardcoded Production API Endpoint',
    regex: /(?:BASE_URL|API_URL|API_BASE|ENDPOINT|SERVER_URL|HOST)\s*[=:]\s*["']https?:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|staging|dev\.|test\.))[\w\-.]+\.[\w]{2,}(?::\d+)?[^\s"']*["']/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['api', 'endpoint', 'url', 'base_url', 'production', 'host', 'server'],
    recommendation: 'Hardcoded production URLs in source are difficult to rotate and may expose environment details. Use environment variables or a build-time config file.',
  },

  // ── Disabled SSL/TLS verification (iOS ATS / Android cleartext) ──────────────
  {
    id: 'mobile-security.ssl_verification_disabled',
    type: 'mobile_security',
    label: 'SSL/TLS Verification Disabled in Mobile Config',
    regex: /NSAllowsArbitraryLoads\s*=\s*(?:YES|true)|android:usesCleartextTraffic\s*=\s*["']true["']|NSExceptionAllowsInsecureHTTPLoads\s*=\s*(?:YES|true)/i,
    severity: 'high',
    confidence: 0.92,
    contextWords: ['NSAllowsArbitraryLoads', 'cleartext', 'ssl', 'tls', 'http', 'insecure', 'traffic'],
    recommendation: 'Disabling SSL/TLS verification exposes traffic to interception. Remove NSAllowsArbitraryLoads and android:usesCleartextTraffic=true from production builds.',
  },

  // ── Insecure storage: SharedPreferences or UserDefaults for secrets ───────────
  {
    id: 'mobile-security.insecure_secret_storage',
    type: 'mobile_security',
    label: 'Secret Stored in SharedPreferences or UserDefaults',
    regex: /(?:(?:putString|setString)\s*\(\s*["'][^"']*(?:password|token|secret|key|credential)[^"']*["']|UserDefaults\b.*?\.(?:set|setValue)\s*\([^,)]*(?:password|token|secret|key|credential))/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['SharedPreferences', 'UserDefaults', 'token', 'password', 'secret', 'key', 'storage'],
    recommendation: 'SharedPreferences and UserDefaults are not encrypted. Use Android Keystore / iOS Keychain for storing sensitive credentials.',
  },

  // ── Deep link / custom URL scheme without input validation ───────────────────
  {
    id: 'mobile-security.deep_link_no_validation',
    type: 'mobile_security',
    label: 'Deep Link Handler Without Input Validation',
    regex: /(?:handleDeepLink|openURL|application\s*:\s*\w+\s*openURL|onNewIntent)\s*\([^)]*\)\s*\{(?![\s\S]*(?:validate|sanitize|check|allowlist|whitelist|parse))[^}]{10,}\}/i,
    severity: 'medium',
    confidence: 0.75,
    contextWords: ['deeplink', 'url', 'scheme', 'intent', 'open', 'validate', 'custom', 'universal'],
    recommendation: 'Deep link handlers without input validation are vulnerable to URI manipulation. Validate all URL components and parameters against an allowlist.',
  },

  // ── Debug mode enabled in config ─────────────────────────────────────────────
  {
    id: 'mobile-security.debug_mode_enabled',
    type: 'mobile_security',
    label: 'Debug Mode Enabled in Config',
    regex: /(?:android:debuggable\s*=\s*["']true["']|DEBUG\s*[=:]\s*(?:true|True|1|YES)\b|BuildConfig\.DEBUG\s*==\s*true)/i,
    severity: 'medium',
    confidence: 0.90,
    contextWords: ['debug', 'debuggable', 'DEBUG', 'build', 'config', 'release', 'production'],
    recommendation: 'Debug mode enabled in config may expose sensitive logs, allow USB debugging, and enable developer tools in production. Disable before release builds.',
  },
];
