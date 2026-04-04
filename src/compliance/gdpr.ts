import type { Finding } from '../types.js';

export interface GdprMapping {
  articles: string[];
  riskLevel: 'high' | 'medium' | 'low';
  remediation: string;
}

const PII_TYPES = new Set(['email', 'phone', 'ssn', 'credit_card', 'national_id', 'passport', 'dob', 'person_name', 'ip_address']);
const SPECIAL_CATEGORIES = new Set(['medical_info', 'political_opinion', 'sexual_orientation', 'religious_belief', 'biometric']);
const SECRET_TYPES = new Set(['api_key', 'connection_string', 'private_key', 'password', 'github_token', 'aws_access_key', 'stripe_key']);

export function mapToGdpr(finding: Finding): GdprMapping | null {
  if (PII_TYPES.has(finding.type)) {
    return {
      articles: ['Art. 5 (Data Minimization)', 'Art. 6 (Lawful Basis)', 'Art. 17 (Right to Erasure)'],
      riskLevel: finding.severity === 'critical' || finding.severity === 'high' ? 'high' : 'medium',
      remediation: `Remove ${finding.type} from agent memory. Implement data minimization practices. Ensure lawful basis for processing.`,
    };
  }
  if (SPECIAL_CATEGORIES.has(finding.type)) {
    return {
      articles: ['Art. 9 (Special Categories)', 'Art. 35 (DPIA Required)'],
      riskLevel: 'high',
      remediation: `Special category data requires explicit consent and DPIA. Remove from agent memory immediately.`,
    };
  }
  if (SECRET_TYPES.has(finding.type)) {
    return {
      articles: ['Art. 25 (Data Protection by Design)', 'Art. 32 (Security of Processing)'],
      riskLevel: 'high',
      remediation: `Credentials in agent memory violate security-by-design principles. Remove and rotate immediately.`,
    };
  }
  if (finding.type === 'mcp_tool_risk' || finding.type === 'hooks_security') {
    return {
      articles: ['Art. 25 (Data Protection by Design)'],
      riskLevel: 'medium',
      remediation: `Agent configuration security issue. Review and harden agent access controls.`,
    };
  }
  return null;
}
