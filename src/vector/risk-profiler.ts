import type { StoreMetadata, StoreRiskProfile, RiskLevel, RiskFactor } from '../types.js';
import { maxSeverity, raiseSeverity } from '../constants.js';
import { scoreInversionRisk } from './inversion-scorer.js';
import { auditIsolation } from './isolation-auditor.js';

export function profileStore(
  metadata: StoreMetadata,
  options?: { rlsPolicies?: string[] },
): StoreRiskProfile {
  const factors: RiskFactor[] = [];
  const recommendations: string[] = [];

  // Inversion risk
  const inversionResult = scoreInversionRisk(metadata);
  factors.push(...inversionResult.factors);
  const inversionRisk = inversionResult.riskLevel;

  if (inversionRisk === 'high' || inversionRisk === 'critical') {
    recommendations.push('Consider using a private fine-tuned embedding model to reduce inversion risk.');
  }

  // Exposure risk — based on access type and whether original text is stored
  let exposureRisk: RiskLevel = 'low';
  if (metadata.accessType === 'api' && !metadata.storesOriginalText) {
    exposureRisk = 'medium';
    factors.push({
      category: 'exposure',
      description: 'API-accessible store without original text — embeddings are sole data source',
      severity: 'medium',
      evidence: `accessType=${metadata.accessType}, storesOriginalText=${metadata.storesOriginalText}`,
    });
  } else if (metadata.accessType === 'api') {
    exposureRisk = 'medium';
    factors.push({
      category: 'exposure',
      description: 'Store accessible via API',
      severity: 'medium',
      evidence: `accessType=${metadata.accessType}`,
    });
  }

  if (metadata.totalVectors > 100000) {
    exposureRisk = raiseSeverity(exposureRisk);
    factors.push({
      category: 'exposure',
      description: 'Large vector store increases exposure surface',
      severity: 'medium',
      evidence: `totalVectors=${metadata.totalVectors}`,
    });
    recommendations.push('Consider implementing scan sampling strategies for large stores.');
  }

  // Isolation risk
  const isolationResult = auditIsolation(metadata.collections, options);
  factors.push(...isolationResult.factors);
  const isolationRisk = isolationResult.riskLevel;

  if (isolationRisk !== 'low') {
    recommendations.push('Review tenant isolation in vector store collections.');
  }

  const overallRisk = maxSeverity([inversionRisk, exposureRisk, isolationRisk]);

  return {
    store: metadata,
    inversionRisk,
    exposureRisk,
    isolationRisk,
    overallRisk,
    factors,
    recommendations,
  };
}
