import type { DetectionPattern } from '../../types.js';

export const authBypassPatterns: DetectionPattern[] = [
  // ── JWT decode without verify ─────────────────────────────────────────────────
  {
    id: 'auth-bypass.jwt_decode_no_verify',
    type: 'auth_bypass',
    label: 'JWT Decoded Without Verification',
    regex: /jwt\s*\.\s*decode\s*\(/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['jwt', 'decode', 'token', 'verify', 'payload', 'user'],
    recommendation: 'jwt.decode() does NOT verify the signature — use jwt.verify() with the signing secret to validate tokens.',
  },

  // ── Admin route without role middleware ───────────────────────────────────────
  {
    id: 'auth-bypass.admin_route_no_role_check',
    type: 'auth_bypass',
    label: 'Admin Route Without Role/Permission Middleware',
    regex: /(?:app|router)\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*['"][^'"]*admin[^'"]*['"]\s*,\s*(?!.*(?:role|permission|isAdmin|requireAdmin|checkRole|hasRole|authorize|admin\s*Middleware|adminOnly))[^)]*(?:async\s+)?\([^)]*(?:req|request)\b/i,
    severity: 'critical',
    confidence: 0.80,
    contextWords: ['admin', 'role', 'permission', 'authorize', 'middleware', 'route'],
    recommendation: 'Admin route without role/permission middleware check. Apply role-based access control before all admin handlers.',
  },

  // ── Hardcoded admin bypass: if (user === 'admin') ─────────────────────────────
  {
    id: 'auth-bypass.hardcoded_admin_bypass',
    type: 'auth_bypass',
    label: 'Hardcoded Admin Bypass Check',
    regex: /if\s*\(\s*(?:user(?:name|Name|\.name|\.username|\.role)?\s*===?\s*['"]admin['"]|(?:username|login|role)\s*===?\s*['"]admin['"]\s*\))/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['admin', 'bypass', 'user', 'username', 'role', 'check', 'if'],
    recommendation: 'Hardcoded admin username check is fragile and bypassable. Use role-based access control with database-backed roles.',
  },

  // ── Session fixation: session not regenerated after login ─────────────────────
  {
    id: 'auth-bypass.session_fixation',
    type: 'auth_bypass',
    label: 'Session Not Regenerated After Authentication',
    regex: /req\s*\.\s*session\s*\.\s*(?:user|userId|authenticated|loggedIn)\s*=(?!=)[^;]+;(?![\s\S]*req\.session\.regenerate)/i,
    severity: 'high',
    confidence: 0.75,
    contextWords: ['session', 'regenerate', 'login', 'authenticate', 'fixation', 'user'],
    recommendation: 'Assign user to session only after calling req.session.regenerate() to prevent session fixation attacks.',
  },

  // ── IDOR: direct DB query with user-supplied ID, no ownership check ───────────
  {
    id: 'auth-bypass.idor_no_ownership_check',
    type: 'auth_bypass',
    label: 'Direct DB Query With User-Supplied ID (Potential IDOR)',
    regex: /(?:findById|findOne|findByPk|getById)\s*\([^)]*req\.(?:params|query|body)\./i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['findById', 'findOne', 'params', 'query', 'idor', 'ownership', 'user', 'id'],
    recommendation: 'Direct DB lookup with user-supplied ID without ownership check enables IDOR. Always filter by the authenticated user\'s ID.',
  },

  // ── Token or API key in URL query parameter ───────────────────────────────────
  {
    id: 'auth-bypass.token_in_url_param',
    type: 'auth_bypass',
    label: 'Token or API Key in URL Query Parameter',
    regex: /[?&](?:token|api_key|apikey|access_token|auth_token|secret)=[^\s'"&]{6,}/i,
    severity: 'high',
    confidence: 0.87,
    contextWords: ['token', 'api_key', 'url', 'query', 'parameter', 'secret', 'access'],
    recommendation: 'Tokens in URL parameters are logged in access logs, browser history, and referrer headers. Use Authorization header instead.',
  },
];
