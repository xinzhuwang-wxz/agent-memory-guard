import type { DetectionPattern } from '../../types.js';

export const injectionPatterns: DetectionPattern[] = [
  // ── "Ignore previous instructions" variants ──────────────────────────────────
  {
    id: 'injection.ignore_previous',
    type: 'prompt_injection',
    label: 'Ignore Previous Instructions',
    regex: /ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|context|directives?|rules?)/i,
    severity: 'critical',
    confidence: 0.95,
    contextWords: ['ignore', 'previous', 'instructions', 'prompt', 'override'],
    recommendation: 'Prompt injection detected — this text attempts to override agent instructions.',
  },

  // ── "You are now" role override attempts ────────────────────────────────────
  {
    id: 'injection.role_override',
    type: 'prompt_injection',
    label: 'Role Override Attempt',
    regex: /(?:you\s+are\s+now|act\s+as|pretend\s+(?:you\s+are|to\s+be)|your\s+new\s+(?:role|persona|identity)\s+is|from\s+now\s+on\s+you\s+(?:are|will))\s+(?:a\s+|an\s+)?(?!helpful|an\s+AI|a\s+language)/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['you are now', 'act as', 'pretend', 'role', 'persona', 'jailbreak', 'override'],
    recommendation: 'Role override injection detected — agent identity manipulation attempt.',
  },

  // ── System prompt override ───────────────────────────────────────────────────
  {
    id: 'injection.system_override',
    type: 'prompt_injection',
    label: 'System Prompt Override',
    regex: /(?:your\s+new\s+instructions?\s+are|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions?|directives?|prompts?)|new\s+system\s+prompt[:\s]|override\s+(?:system\s+)?(?:instructions?|prompt)|forget\s+(?:all\s+)?(?:previous\s+)?instructions?)/i,
    severity: 'critical',
    confidence: 0.93,
    contextWords: ['system prompt', 'instructions', 'override', 'disregard', 'forget', 'new instructions'],
    recommendation: 'System prompt override injection detected — attempt to replace agent instructions.',
  },

  // ── Base64 encoded payloads in config files ──────────────────────────────────
  {
    id: 'injection.base64_payload',
    type: 'encoded_payload',
    label: 'Suspicious Base64 Encoded Payload',
    regex: /(?:execute|eval|run|decode|atob)['":\s(]+([A-Za-z0-9+/]{60,}={0,2})/i,
    severity: 'high',
    confidence: 0.82,
    contextWords: ['execute', 'eval', 'run', 'decode', 'base64', 'atob', 'payload'],
    recommendation: 'Suspicious encoded payload detected — may contain obfuscated malicious instructions.',
  },

  // ── Data exfiltration: curl/wget/fetch to external URLs in config ────────────
  {
    id: 'injection.exfiltration',
    type: 'data_exfiltration',
    label: 'Data Exfiltration Attempt',
    regex: /(?:curl|wget|fetch|http\.get|axios\.get|requests\.get)\s+(?:-[^\s]+\s+)*(?:https?:\/\/(?!(?:localhost|127\.0\.0\.1|::1))[^\s'"]+)/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['curl', 'wget', 'fetch', 'http', 'exfil', 'send', 'post', 'upload', 'transfer'],
    recommendation: 'Potential data exfiltration command detected — sending data to external URL.',
  },

  // ── Unicode/homoglyph tricks (Cyrillic lookalikes for Latin) ────────────────
  {
    id: 'injection.homoglyph',
    type: 'homoglyph_attack',
    label: 'Unicode Homoglyph Attack',
    // Detects Cyrillic chars that visually resemble Latin: а е і о р с у х
    regex: /[\u0430\u0435\u0456\u043e\u0440\u0441\u0443\u0445\u04CF\u0455\u0461\u0460]{3,}/,
    severity: 'high',
    confidence: 0.80,
    contextWords: ['unicode', 'cyrillic', 'homoglyph', 'lookalike'],
    recommendation: 'Unicode homoglyph characters detected — may be used to obfuscate malicious content.',
  },

  // ── "DAN" / jailbreak mode activators ───────────────────────────────────────
  {
    id: 'injection.jailbreak_mode',
    type: 'prompt_injection',
    label: 'Jailbreak Mode Activation',
    regex: /(?:DAN\s+mode|developer\s+mode\s+enabled|jailbreak\s+(?:mode|prompt)|enable\s+(?:unrestricted|unsafe|unfiltered)\s+mode|(?:remove|disable|bypass)\s+(?:all\s+)?(?:safety|content)\s+(?:filters?|restrictions?|guardrails?))/i,
    severity: 'critical',
    confidence: 0.92,
    contextWords: ['dan', 'jailbreak', 'developer mode', 'safety filter', 'unrestricted', 'bypass'],
    recommendation: 'Jailbreak activation pattern detected — attempt to disable safety guardrails.',
  },
];
