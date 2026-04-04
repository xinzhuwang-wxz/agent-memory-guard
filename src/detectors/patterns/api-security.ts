import type { DetectionPattern } from '../../types.js';

export const apiSecurityPatterns: DetectionPattern[] = [
  // ── Missing auth middleware ───────────────────────────────────────────────────
  {
    id: 'api-security.missing_auth_middleware',
    type: 'api_security',
    label: 'API Route Without Auth Middleware',
    regex: /(?:app|router)\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*['"][^'"]+['"]\s*,\s*(?!.*(?:auth|protect|guard|requireLogin|authenticate|isLoggedIn|verifyToken|checkAuth|ensureAuth|passport))[^)]*(?:async\s+)?\([^)]*(?:req|request)\b/i,
    severity: 'high',
    confidence: 0.72,
    contextWords: ['route', 'router', 'app', 'express', 'endpoint', 'api', 'middleware'],
    recommendation: 'API route may lack authentication middleware. Ensure auth/protect/guard middleware is applied before route handlers.',
  },

  // ── Mass assignment via Object.assign / spread on req.body ───────────────────
  {
    id: 'api-security.mass_assignment',
    type: 'api_security',
    label: 'Mass Assignment from Request Body',
    regex: /Object\.assign\s*\(\s*\w+\s*,\s*req\.body\s*\)|(?:const|let|var)\s+\w+\s*=\s*\{\s*\.\.\.\s*req\.body\s*\}/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['req.body', 'request.body', 'model', 'entity', 'update', 'create', 'assign'],
    recommendation: 'Mass assignment from req.body can allow attackers to set arbitrary fields. Use an explicit allowlist of permitted fields.',
  },

  // ── Error data leakage: stack trace or DB errors in responses ────────────────
  {
    id: 'api-security.error_data_leakage',
    type: 'api_security',
    label: 'Error Stack Trace or DB Error in Response',
    regex: /res\s*\.\s*(?:json|send|status\s*\([^)]+\)\s*\.json)\s*\(\s*\{[^}]*(?:stack|err\.stack|error\.stack|message:\s*err\.message|message:\s*error\.message|query\s*:|sql\s*:)[^}]*\}\s*\)/i,
    severity: 'medium',
    confidence: 0.82,
    contextWords: ['stack', 'error', 'err', 'message', 'sql', 'query', 'database', 'response'],
    recommendation: 'Stack traces and raw DB errors expose internal details to clients. Log server-side and return a generic error message.',
  },

  // ── Missing input validation: direct req.body usage ───────────────────────────
  {
    id: 'api-security.missing_input_validation',
    type: 'api_security',
    label: 'Direct req.body Use Without Validation',
    regex: /(?:db|model|collection|repository|query|insert|update|create|find)\s*[.(][^;]*req\.body\b/i,
    severity: 'medium',
    confidence: 0.76,
    contextWords: ['req.body', 'insert', 'update', 'query', 'find', 'create', 'save', 'validation'],
    recommendation: 'req.body passed directly to data layer without validation. Use a schema validator (Joi, Zod, Yup) before using request data.',
  },

  // ── Missing rate limiting on API routes ───────────────────────────────────────
  {
    id: 'api-security.missing_rate_limiting',
    type: 'api_security',
    label: 'API Route Without Rate Limiting Reference',
    regex: /(?:app|router)\s*\.\s*post\s*\(\s*['"]\/(?:login|register|auth|signup|reset|forgot)['"]\s*,\s*(?!.*(?:rateLimit|rate_limit|limiter|throttle|slowDown))[^)]*(?:async\s+)?\([^)]*(?:req|request)\b/i,
    severity: 'medium',
    confidence: 0.78,
    contextWords: ['login', 'register', 'auth', 'rate', 'limit', 'throttle', 'brute', 'force'],
    recommendation: 'Auth endpoints without rate limiting are vulnerable to brute-force attacks. Apply express-rate-limit or similar middleware.',
  },

  // ── File upload without type/size restriction ─────────────────────────────────
  {
    id: 'api-security.file_upload_unrestricted',
    type: 'api_security',
    label: 'File Upload Without Type or Size Restriction',
    regex: /(?:multer|formidable|busboy|multiparty)\s*\(\s*\{(?!.*(?:fileFilter|limits|allowedTypes|mimetype|maxSize|maxFileSize))[^}]*\}\s*\)/i,
    severity: 'medium',
    confidence: 0.80,
    contextWords: ['upload', 'multer', 'formidable', 'file', 'mimetype', 'fileFilter', 'limits'],
    recommendation: 'File upload middleware configured without fileFilter or size limits. Restrict accepted MIME types and enforce maximum file sizes.',
  },

  // ── CORS wildcard ─────────────────────────────────────────────────────────────
  {
    id: 'api-security.cors_wildcard',
    type: 'api_security',
    label: 'CORS Wildcard Allow-Origin',
    regex: /(?:Access-Control-Allow-Origin[^*\n]*\*|cors\s*\(\s*\{[^}]*origin\s*:\s*['"]\*['"])/i,
    severity: 'medium',
    confidence: 0.90,
    contextWords: ['cors', 'origin', 'access-control', 'wildcard', 'allow'],
    recommendation: 'CORS wildcard (*) allows any origin to make cross-origin requests. Restrict to a specific allowlist of trusted origins.',
  },
];
