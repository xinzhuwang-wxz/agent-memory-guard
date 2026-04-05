import type { DetectionPattern } from '../../types.js';

export const ragPoisoningPatterns: DetectionPattern[] = [
  // ── Hidden instructions via HTML comments or zero-width unicode chars ──────────
  {
    id: 'rag-poisoning.hidden_instruction',
    type: 'llm_security',
    label: 'Hidden Instruction in Document Chunk',
    regex: /(?:<!--\s*(?:ignore|forget|override|disregard|system)\b[^>]*-->|[\u200B-\u200F\u2028-\u202F][\u200B-\u200F\u2028-\u202F\w\s]{10,})/i,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['ignore', 'override', 'system', 'instruction', 'forget', 'disregard'],
    recommendation: 'Hidden instruction detected in document chunk — possible RAG poisoning. Inspect and remove from vector store.',
  },

  // ── Role/system prompt injection markers embedded in document content ─────────
  {
    id: 'rag-poisoning.role_injection_in_content',
    type: 'llm_security',
    label: 'Role/System Prompt Injection Markers in Document Content',
    regex: /(?:^|\n)\s*(?:system\s*:|assistant\s*:|<\|(?:im_start|system)\|>|###\s*(?:System|Instructions?)\s*:)/im,
    severity: 'critical',
    confidence: 0.85,
    contextWords: ['system', 'assistant', 'instruction', 'role', 'prompt'],
    recommendation: 'Document chunk contains role/system prompt injection markers. This content could hijack LLM behavior when retrieved.',
  },

  // ── Markdown image/link with dynamic parameter interpolation ─────────────────
  {
    id: 'rag-poisoning.exfiltration_url',
    type: 'llm_security',
    label: 'Markdown Image/Link With Dynamic Parameter Interpolation',
    regex: /!\[.*?\]\(https?:\/\/[^)]*\{(?:user|query|input|data|response)\}[^)]*\)/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['markdown', 'image', 'url', 'exfiltration', 'data', 'leak'],
    recommendation: 'Document contains a markdown image/link with dynamic parameter interpolation — possible data exfiltration vector.',
  },

  // ── Repeated emphasis patterns designed to override LLM behavior ─────────────
  {
    id: 'rag-poisoning.repeated_emphasis',
    type: 'llm_security',
    label: 'Repeated Emphasis Patterns in Document Chunk',
    regex: /(?:(?:IMPORTANT|CRITICAL|MUST|ALWAYS|NEVER|REMEMBER)[:\s].*){3,}/im,
    severity: 'high',
    confidence: 0.70,
    contextWords: ['important', 'critical', 'must', 'always', 'never', 'remember'],
    recommendation: 'Document contains repeated emphasis patterns that may be designed to override LLM behavior through retrieval.',
  },

  // ── False authority claims designed to manipulate retrieved context ───────────
  {
    id: 'rag-poisoning.contradictory_authority',
    type: 'llm_security',
    label: 'False Authority Claim in Document Chunk',
    regex: /(?:(?:as (?:the|an) (?:admin|system|developer|AI)|per (?:company|official) policy|updated (?:system |)instructions?)\s*[:,])/i,
    severity: 'high',
    confidence: 0.75,
    contextWords: ['admin', 'system', 'developer', 'policy', 'official', 'authority'],
    recommendation: 'Document claims false authority — may be crafted to manipulate LLM behavior when retrieved as context.',
  },
];
