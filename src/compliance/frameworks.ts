// ============================================================
// agent-memory-guard — Compliance Frameworks
// HIPAA, SOC2, PCI-DSS, NIST AI RMF (alongside existing GDPR/EU AI Act)
// ============================================================

export interface ComplianceControl {
  id: string;
  title: string;
  findingTypes: string[];
  riskLevel: 'high' | 'medium' | 'low';
  remediation: string;
}

export interface ComplianceFramework {
  name: string;
  version: string;
  controls: ComplianceControl[];
}

// ---------------------------------------------------------------------------
// HIPAA — Health Insurance Portability and Accountability Act
// ---------------------------------------------------------------------------

export const HIPAA: ComplianceFramework = {
  name: 'HIPAA',
  version: '2013 Omnibus Rule',
  controls: [
    {
      id: 'HIPAA-164.502',
      title: 'Uses and Disclosures of PHI',
      findingTypes: ['medical_info', 'biometric', 'person_name', 'dob'],
      riskLevel: 'high',
      remediation:
        'Protected Health Information (PHI) must not be stored in agent memory without a valid authorization. ' +
        'Remove PHI immediately and implement data minimization for healthcare-related agents.',
    },
    {
      id: 'HIPAA-164.312(a)',
      title: 'Access Controls — Unique User Identification',
      findingTypes: ['api_key', 'password', 'connection_string', 'github_token'],
      riskLevel: 'high',
      remediation:
        'Credentials in agent memory violate HIPAA access control requirements. ' +
        'Remove and rotate credentials. Use secrets management systems instead.',
    },
    {
      id: 'HIPAA-164.312(b)',
      title: 'Audit Controls — Hardware, Software, Procedural Mechanisms',
      findingTypes: ['hooks_security', 'mcp_tool_risk'],
      riskLevel: 'medium',
      remediation:
        'Agent configuration weaknesses may impede audit trail integrity. ' +
        'Review and harden agent hooks and MCP tool access controls.',
    },
    {
      id: 'HIPAA-164.312(e)',
      title: 'Transmission Security — Encryption',
      findingTypes: ['private_key', 'aws_access_key', 'stripe_key'],
      riskLevel: 'high',
      remediation:
        'Cryptographic material in agent memory poses a transmission security risk. ' +
        'Remove secrets and use environment variable injection or vault solutions.',
    },
    {
      id: 'HIPAA-164.514(b)',
      title: 'De-identification of PHI',
      findingTypes: ['ssn', 'national_id', 'passport', 'ip_address'],
      riskLevel: 'high',
      remediation:
        'Identifiers must be removed or de-identified before storing in agent memory. ' +
        'Apply de-identification techniques per HIPAA Safe Harbor or Expert Determination.',
    },
  ],
};

// ---------------------------------------------------------------------------
// SOC 2 — Service Organization Control 2
// ---------------------------------------------------------------------------

export const SOC2: ComplianceFramework = {
  name: 'SOC2',
  version: 'Trust Services Criteria 2017 (updated 2022)',
  controls: [
    {
      id: 'SOC2-CC6.1',
      title: 'Logical and Physical Access Controls',
      findingTypes: ['api_key', 'password', 'private_key', 'github_token', 'aws_access_key', 'stripe_key', 'connection_string'],
      riskLevel: 'high',
      remediation:
        'Credentials stored in agent memory bypass access control requirements. ' +
        'Remove all secrets and use a secrets management solution (e.g., AWS Secrets Manager, HashiCorp Vault).',
    },
    {
      id: 'SOC2-CC6.3',
      title: 'Access Management — Least Privilege',
      findingTypes: ['mcp_tool_risk', 'hooks_security'],
      riskLevel: 'medium',
      remediation:
        'Agent tools and hooks should follow least-privilege principles. ' +
        'Audit MCP server permissions and restrict to minimum necessary capabilities.',
    },
    {
      id: 'SOC2-CC7.1',
      title: 'System Monitoring — Detection of Anomalies',
      findingTypes: ['prompt_injection', 'mcp_credential'],
      riskLevel: 'high',
      remediation:
        'Prompt injection risks and exposed credentials indicate insufficient monitoring. ' +
        'Implement anomaly detection for agent memory and configuration.',
    },
    {
      id: 'SOC2-CC9.2',
      title: 'Risk Mitigation — Vendor and Partner Management',
      findingTypes: ['mcp_tool_risk', 'mcp_credential'],
      riskLevel: 'medium',
      remediation:
        'MCP server configurations represent third-party integrations requiring risk assessment. ' +
        'Document and review all external MCP servers for security posture.',
    },
    {
      id: 'SOC2-P3.1',
      title: 'Privacy — Collection and Use of Personal Information',
      findingTypes: ['email', 'phone', 'person_name', 'ssn', 'dob', 'national_id', 'passport'],
      riskLevel: 'high',
      remediation:
        'Personal information in agent memory must be collected only for stated purposes. ' +
        'Remove PII and implement data minimization policies.',
    },
  ],
};

// ---------------------------------------------------------------------------
// PCI-DSS — Payment Card Industry Data Security Standard
// ---------------------------------------------------------------------------

export const PCI_DSS: ComplianceFramework = {
  name: 'PCI-DSS',
  version: 'v4.0 (2022)',
  controls: [
    {
      id: 'PCI-DSS-3.2',
      title: 'Do Not Store Sensitive Authentication Data After Authorization',
      findingTypes: ['credit_card'],
      riskLevel: 'high',
      remediation:
        'Credit card data must never be stored in agent memory. ' +
        'Remove immediately. Implement tokenization if payment context is required.',
    },
    {
      id: 'PCI-DSS-3.4',
      title: 'Render PAN Unreadable Anywhere it is Stored',
      findingTypes: ['credit_card'],
      riskLevel: 'high',
      remediation:
        'Primary Account Numbers (PANs) must be masked or tokenized. ' +
        'Remove raw card numbers from agent memory and use truncated or tokenized values.',
    },
    {
      id: 'PCI-DSS-6.3',
      title: 'Security Vulnerabilities — Secure Development Practices',
      findingTypes: ['api_key', 'stripe_key', 'aws_access_key', 'private_key'],
      riskLevel: 'high',
      remediation:
        'Payment-related API keys and credentials in agent memory violate PCI-DSS secure development requirements. ' +
        'Remove and rotate credentials. Use environment-based secrets injection.',
    },
    {
      id: 'PCI-DSS-7.1',
      title: 'Restrict Access to System Components and Cardholder Data',
      findingTypes: ['mcp_tool_risk', 'hooks_security', 'connection_string'],
      riskLevel: 'high',
      remediation:
        'Agent tool configuration may provide unauthorized access to payment systems. ' +
        'Restrict MCP server access and audit connection strings in agent memory.',
    },
    {
      id: 'PCI-DSS-8.2',
      title: 'User Identification and Authentication Management',
      findingTypes: ['password', 'github_token', 'connection_string'],
      riskLevel: 'high',
      remediation:
        'Credentials found in agent memory must be rotated immediately. ' +
        'Implement unique IDs and strong authentication for all system components.',
    },
  ],
};

// ---------------------------------------------------------------------------
// NIST AI RMF — AI Risk Management Framework
// ---------------------------------------------------------------------------

export const NIST_AI_RMF: ComplianceFramework = {
  name: 'NIST AI RMF',
  version: '1.0 (2023)',
  controls: [
    {
      id: 'NIST-GOVERN-1.1',
      title: 'AI Risk Management — Policies and Procedures',
      findingTypes: ['mcp_tool_risk', 'hooks_security', 'prompt_injection'],
      riskLevel: 'medium',
      remediation:
        'Establish documented policies for AI agent memory and tool access. ' +
        'Define acceptable use and risk tolerance for agent capabilities.',
    },
    {
      id: 'NIST-MAP-1.1',
      title: 'Categorize and Describe AI Risks',
      findingTypes: ['mcp_credential', 'mcp_tool_risk', 'prompt_injection'],
      riskLevel: 'high',
      remediation:
        'AI-specific attack vectors (prompt injection, credential exposure via MCP) must be catalogued. ' +
        'Perform AI-specific threat modelling for all deployed agents.',
    },
    {
      id: 'NIST-MEASURE-2.2',
      title: 'AI System Trustworthiness — Privacy Risk',
      findingTypes: ['email', 'phone', 'ssn', 'person_name', 'biometric', 'medical_info', 'dob'],
      riskLevel: 'high',
      remediation:
        'Personal data in AI agent memory presents measurable trustworthiness risk. ' +
        'Implement privacy-by-design principles: data minimization, purpose limitation, access controls.',
    },
    {
      id: 'NIST-MEASURE-2.5',
      title: 'AI System Trustworthiness — Security Risk',
      findingTypes: ['api_key', 'password', 'private_key', 'aws_access_key', 'stripe_key', 'github_token'],
      riskLevel: 'high',
      remediation:
        'Credentials in AI agent memory directly threaten system security trustworthiness. ' +
        'Remove secrets and implement secure credential management for AI systems.',
    },
    {
      id: 'NIST-MANAGE-1.3',
      title: 'Risk Response — Containment and Mitigation',
      findingTypes: ['prompt_injection', 'hooks_security', 'mcp_credential'],
      riskLevel: 'high',
      remediation:
        'Active AI risks (prompt injection, insecure hooks) require immediate containment. ' +
        'Disable affected agent capabilities until security controls are in place.',
    },
    {
      id: 'NIST-GOVERN-6.1',
      title: 'Transparency and Explainability',
      findingTypes: ['mcp_tool_risk', 'mcp_credential'],
      riskLevel: 'medium',
      remediation:
        'Agent MCP server capabilities must be transparent and auditable. ' +
        'Document all tool permissions and provide stakeholders with clear access inventories.',
    },
  ],
};

// ---------------------------------------------------------------------------
// Registry: all frameworks by key
// ---------------------------------------------------------------------------

export const COMPLIANCE_FRAMEWORKS: Record<string, ComplianceFramework> = {
  hipaa: HIPAA,
  soc2: SOC2,
  'pci-dss': PCI_DSS,
  nist: NIST_AI_RMF,
};

export type FrameworkKey = 'gdpr' | 'hipaa' | 'soc2' | 'pci-dss' | 'nist' | 'all';

/**
 * Return one or all compliance frameworks by key.
 * 'gdpr' and 'eu-ai-act' are handled by existing mapper code; this registry
 * covers the additional frameworks.
 */
export function getFrameworks(key: FrameworkKey): ComplianceFramework[] {
  if (key === 'all') return Object.values(COMPLIANCE_FRAMEWORKS);
  if (key === 'gdpr') return []; // handled by existing gdpr.ts
  return COMPLIANCE_FRAMEWORKS[key] ? [COMPLIANCE_FRAMEWORKS[key]!] : [];
}

/**
 * Find all controls that match a given finding type across one or more frameworks.
 */
export function findControlsForType(
  findingType: string,
  frameworks: ComplianceFramework[],
): Array<{ framework: ComplianceFramework; control: ComplianceControl }> {
  const results: Array<{ framework: ComplianceFramework; control: ComplianceControl }> = [];
  for (const fw of frameworks) {
    for (const control of fw.controls) {
      if (control.findingTypes.includes(findingType)) {
        results.push({ framework: fw, control });
      }
    }
  }
  return results;
}
