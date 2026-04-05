import type { Finding, RiskScore } from './types.js';
import { SEVERITY_WEIGHTS, PII_TYPES, SECRET_TYPES, CONFIG_TYPES, VECTOR_SECURITY_TYPES } from './constants.js';

const GRADES: { max: number; grade: string; tagline: string }[] = [
  { max: 2, grade: 'A', tagline: "Your agent's memory is clean" },
  { max: 4, grade: 'B', tagline: 'Minor exposure detected' },
  { max: 6, grade: 'C', tagline: 'Significant sensitive data in memory' },
  { max: 8, grade: 'D', tagline: 'High risk — take action now' },
  { max: 10, grade: 'F', tagline: 'Your agent remembers too much' },
];

export function computeRiskScore(findings: Finding[]): RiskScore {
  let piiExposure = 0;
  let secretLeakage = 0;
  let configSecurity = 0;
  let dataRetention = 0;
  let vectorSecurity = 0;

  for (const f of findings) {
    const w = SEVERITY_WEIGHTS[f.severity];
    if (isPiiType(f.type)) {
      piiExposure += w;
    } else if (isSecretType(f.type)) {
      secretLeakage += w;
    } else if (isConfigType(f.type)) {
      configSecurity += w;
    } else if (isVectorType(f.type)) {
      vectorSecurity += w;
    } else {
      dataRetention += w;
    }
  }

  piiExposure = Math.min(10, piiExposure);
  secretLeakage = Math.min(10, secretLeakage);
  configSecurity = Math.min(10, configSecurity);
  dataRetention = Math.min(10, dataRetention);
  vectorSecurity = Math.min(10, vectorSecurity);

  // Conditional weight branching: if vector findings exist, use 5-bucket weights.
  // If no vector findings, keep original 4-bucket weights for behavioral regression safety.
  let overall: number;
  if (vectorSecurity > 0) {
    overall = Math.min(
      10,
      piiExposure * 0.30 +
        secretLeakage * 0.30 +
        configSecurity * 0.15 +
        dataRetention * 0.10 +
        vectorSecurity * 0.15,
    );
  } else {
    overall = Math.min(
      10,
      piiExposure * 0.35 +
        secretLeakage * 0.35 +
        configSecurity * 0.15 +
        dataRetention * 0.15,
    );
  }

  const gradeEntry = GRADES.find((g) => overall <= g.max) ?? GRADES[GRADES.length - 1]!;

  return {
    overall: Math.round(overall * 10) / 10,
    grade: gradeEntry.grade,
    tagline: gradeEntry.tagline,
    breakdown: {
      piiExposure: Math.round(piiExposure * 10) / 10,
      secretLeakage: Math.round(secretLeakage * 10) / 10,
      configSecurity: Math.round(configSecurity * 10) / 10,
      dataRetention: Math.round(dataRetention * 10) / 10,
      ...(vectorSecurity > 0 ? { vectorSecurity: Math.round(vectorSecurity * 10) / 10 } : {}),
    },
  };
}

function isPiiType(type: string): boolean {
  return PII_TYPES.has(type);
}

function isSecretType(type: string): boolean {
  return SECRET_TYPES.has(type);
}

function isConfigType(type: string): boolean {
  return CONFIG_TYPES.has(type);
}

function isVectorType(type: string): boolean {
  return VECTOR_SECURITY_TYPES.has(type);
}
