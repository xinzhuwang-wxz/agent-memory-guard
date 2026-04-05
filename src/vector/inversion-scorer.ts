import type { StoreMetadata, RiskLevel, RiskFactor, Severity } from '../types.js';

interface InversionScoreResult {
  riskLevel: RiskLevel;
  factors: RiskFactor[];
}

const HIGH_RISK_MODEL_PATTERNS = [
  /ada-002/i,
  /ada-003/i,
  /3-small/i,
  /3-large/i,
  /text-embedding/i,
];

const MEDIUM_RISK_MODEL_PATTERNS = [
  /\be5\b/i,
  /\bbge\b/i,
  /\bgte\b/i,
  /instructor/i,
  /sentence-transformers/i,
];

function scoreModel(model: string | undefined): { score: number; evidence: string } {
  if (!model) {
    return { score: 2, evidence: 'Embedding model unknown; defaulting to medium risk' };
  }
  if (HIGH_RISK_MODEL_PATTERNS.some((p) => p.test(model))) {
    return {
      score: 3,
      evidence: `Model "${model}" is in the OpenAI family with known public inversion research`,
    };
  }
  if (MEDIUM_RISK_MODEL_PATTERNS.some((p) => p.test(model))) {
    return {
      score: 2,
      evidence: `Model "${model}" is an open-source embedding model with moderate inversion risk`,
    };
  }
  return {
    score: 1,
    evidence: `Model "${model}" appears to be private or fine-tuned; lower inversion risk`,
  };
}

function scoreDimensions(dimensions: number): { score: number; evidence: string } {
  if (dimensions >= 1536) {
    return {
      score: 3,
      evidence: `${dimensions} dimensions (≥1536) preserves high information density, raising inversion risk`,
    };
  }
  if (dimensions >= 768) {
    return {
      score: 2,
      evidence: `${dimensions} dimensions (768–1535) carries moderate inversion risk`,
    };
  }
  return {
    score: 1,
    evidence: `${dimensions} dimensions (<768) lower information density reduces inversion risk`,
  };
}

function scoreOriginalText(storesOriginalText: boolean): { score: number; evidence: string } {
  if (!storesOriginalText) {
    return {
      score: 3,
      evidence: 'Original text is not stored; embedding is the sole information source, maximising inversion impact',
    };
  }
  return {
    score: 1,
    evidence: 'Original text is stored alongside embeddings; successful inversion is less impactful',
  };
}

function scoreAccessType(accessType: 'local' | 'api'): { score: number; evidence: string } {
  if (accessType === 'api') {
    return {
      score: 3,
      evidence: 'Store is exposed via a public or authenticated API; increases remote inversion attack surface',
    };
  }
  return {
    score: 1,
    evidence: 'Store is accessed via local file; inversion attacks require local access',
  };
}

function averageToRiskLevel(avg: number): RiskLevel {
  if (avg >= 2.5) return 'critical';
  if (avg >= 2.0) return 'high';
  if (avg >= 1.5) return 'medium';
  return 'low';
}

function severityFromScore(score: number): Severity {
  if (score === 3) return 'high';
  if (score === 2) return 'medium';
  return 'low';
}

export function scoreInversionRisk(metadata: StoreMetadata): InversionScoreResult {
  const modelResult = scoreModel(metadata.embeddingModel);
  const dimResult = scoreDimensions(metadata.dimensions);
  const textResult = scoreOriginalText(metadata.storesOriginalText);
  const accessResult = scoreAccessType(metadata.accessType);

  const avg = (modelResult.score + dimResult.score + textResult.score + accessResult.score) / 4;
  const riskLevel = averageToRiskLevel(avg);

  const factors: RiskFactor[] = [
    {
      category: 'inversion',
      description: 'Embedding model inversion research exposure',
      severity: severityFromScore(modelResult.score),
      evidence: modelResult.evidence,
    },
    {
      category: 'inversion',
      description: 'Embedding dimensionality',
      severity: severityFromScore(dimResult.score),
      evidence: dimResult.evidence,
    },
    {
      category: 'inversion',
      description: 'Original text availability',
      severity: severityFromScore(textResult.score),
      evidence: textResult.evidence,
    },
    {
      category: 'inversion',
      description: 'Vector store access type',
      severity: severityFromScore(accessResult.score),
      evidence: accessResult.evidence,
    },
  ];

  return { riskLevel, factors };
}
