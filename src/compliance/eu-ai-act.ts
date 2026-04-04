import type { Finding } from '../types.js';

export function mapToEuAiAct(finding: Finding): { relevant: boolean; rationale: string } {
  // AI Act relevance: agent memory with PII triggers AI Act considerations
  const piiRelated = ['email', 'phone', 'ssn', 'person_name', 'national_id', 'dob', 'credit_card'].includes(finding.type);
  const aiSpecific = ['prompt_injection', 'hooks_security', 'mcp_tool_risk', 'mcp_credential'].includes(finding.type);

  if (piiRelated) {
    return { relevant: true, rationale: 'AI system processes personal data — subject to EU AI Act transparency and data governance requirements.' };
  }
  if (aiSpecific) {
    return { relevant: true, rationale: 'AI agent security configuration issue — may affect AI Act compliance for high-risk AI systems.' };
  }
  return { relevant: false, rationale: '' };
}
