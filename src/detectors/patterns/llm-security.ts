import type { DetectionPattern } from '../../types.js';

export const llmSecurityPatterns: DetectionPattern[] = [
  // ── Prompt template with user input (Python f-string or JS template literal) ──
  {
    id: 'llm-security.prompt_user_input_injection',
    type: 'llm_security',
    label: 'User Input Directly Interpolated Into Prompt Template',
    regex: /(?:f["'](?:[^"']*\{user_input\}|[^"']*\{user_message\}|[^"']*\{query\})[^"']*["']|`[^`]*\$\{(?:userInput|userMessage|userQuery|user_input|user_message|query)\}[^`]*`)/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['prompt', 'user_input', 'template', 'inject', 'llm', 'query', 'message'],
    recommendation: 'Directly interpolating user input into LLM prompts enables prompt injection. Sanitize input and use structured message formats (system/user roles) to isolate user content.',
  },

  // ── RAG context injected into prompt without sanitization ────────────────────
  {
    id: 'llm-security.rag_context_injection',
    type: 'llm_security',
    label: 'RAG Retrieval Results Injected Into Prompt Without Sanitization',
    regex: /(?:context|retrieved_docs?|search_results?|documents?)\s*\+\s*(?:prompt|query|message|instruction)|(?:prompt|template)\s*\+\s*(?:context|retrieved_docs?|search_results?)/i,
    severity: 'high',
    confidence: 0.80,
    contextWords: ['rag', 'retrieval', 'context', 'inject', 'prompt', 'vector', 'document', 'embed'],
    recommendation: 'Retrieved RAG context injected directly into prompts can carry attacker-controlled content. Wrap retrieved context in delimiters and validate content before use.',
  },

  // ── LLM output used as code (eval/exec) ───────────────────────────────────────
  {
    id: 'llm-security.llm_output_as_code',
    type: 'llm_security',
    label: 'LLM Output Evaluated as Code',
    regex: /(?:eval|exec)\s*\(\s*(?:llm_response|completion|response|output|generated_code|result)\s*\)/i,
    severity: 'critical',
    confidence: 0.93,
    contextWords: ['eval', 'exec', 'llm', 'output', 'completion', 'code', 'execute', 'response'],
    recommendation: 'Executing LLM-generated text as code enables remote code execution via prompt injection. Use a sandboxed execution environment with strict allowlists.',
  },

  // ── System prompt stored in a public/frontend-accessible location ─────────────
  {
    id: 'llm-security.system_prompt_in_frontend',
    type: 'llm_security',
    label: 'System Prompt in Frontend or Public Directory',
    regex: /system[_\-]?prompt\s*[:=]\s*["'`][^"'`]{20,}["'`]/i,
    severity: 'high',
    confidence: 0.78,
    contextWords: ['system_prompt', 'system prompt', 'frontend', 'public', 'client', 'js', 'browser'],
    recommendation: 'System prompts in frontend code are exposed to all users. Keep system prompts server-side only and never bundle them into client-facing assets.',
  },

  // ── API key or token hardcoded inside a prompt template ───────────────────────
  {
    id: 'llm-security.api_key_in_prompt',
    type: 'llm_security',
    label: 'API Key or Token Hardcoded in Prompt Template',
    regex: /(?:prompt|template|system_prompt|instruction)\s*[=:]\s*["'`][^"'`]*(?:sk-[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9\-._~+/]{20,}|api[_\-]?key\s*[:=]\s*[A-Za-z0-9]{16,})[^"'`]*["'`]/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['api_key', 'token', 'bearer', 'prompt', 'template', 'secret', 'key', 'sk-'],
    recommendation: 'API keys in prompt templates will be visible to the LLM and potentially logged. Load secrets from environment variables and never embed them in prompts.',
  },

  // ── LLM tool call output used without validation ──────────────────────────────
  {
    id: 'llm-security.unvalidated_tool_call_output',
    type: 'llm_security',
    label: 'LLM Tool Call Output Used Without Validation',
    regex: /tool[_\-]?(?:result|output|response|call)\s*\.\s*\w+\s*(?:=|\+=|push|exec|eval|spawn|run|call|apply)\b/i,
    severity: 'high',
    confidence: 0.78,
    contextWords: ['tool', 'function_call', 'tool_result', 'output', 'validate', 'schema', 'execute'],
    recommendation: 'LLM tool outputs should be validated against an expected schema before use. Unvalidated tool outputs can carry injected payloads.',
  },
];
