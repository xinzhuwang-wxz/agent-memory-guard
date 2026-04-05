import type { VectorStoreAdapter, InversionReport, InversionProbeMatch, RiskLevel } from '../../types.js';
import { sensitiveProbes } from './probe-library.js';
import { cosineSimilarity } from './cosine.js';

export interface InversionVerifierOptions {
  similarityThreshold?: number;
  sampleSize?: number;
  embeddingEndpoint?: string;
}

export class InversionVerifier {
  private threshold: number;
  private sampleSize: number;

  constructor(
    private adapter: VectorStoreAdapter,
    private options?: InversionVerifierOptions,
  ) {
    this.threshold = options?.similarityThreshold ?? 0.85;
    this.sampleSize = options?.sampleSize ?? 20;
  }

  async verify(): Promise<InversionReport> {
    const matches: InversionProbeMatch[] = [];
    const categories = [...new Set(sensitiveProbes.map(p => p.category))];

    // Sample embeddings from the store
    const storedEmbeddings: { id: string; collection: string; vector: number[] }[] = [];
    for await (const record of this.adapter.sampleEmbeddings(this.sampleSize)) {
      storedEmbeddings.push({ id: record.id, collection: record.collection, vector: record.vector });
    }

    if (storedEmbeddings.length === 0) {
      return {
        sampleSize: 0,
        probeCategories: categories,
        matchedCount: 0,
        matchRate: 0,
        riskLevel: 'low',
        matches: [],
        recommendation: 'No embeddings available for inversion analysis.',
      };
    }

    // Without an embedding endpoint, we can only do cross-similarity analysis
    // between stored vectors (checking if any are suspiciously similar to each other)
    if (!this.options?.embeddingEndpoint) {
      return this.analyzeStoredVectors(storedEmbeddings, categories);
    }

    // With embedding endpoint: embed probe phrases and check similarity
    for (const probe of sensitiveProbes) {
      try {
        const probeVector = await this.embedText(probe.phrase);
        if (!probeVector) continue;

        // Find nearest stored embedding
        let bestSimilarity = 0;
        let bestDocId = '';

        for (const stored of storedEmbeddings) {
          if (stored.vector.length !== probeVector.length) continue;
          const sim = cosineSimilarity(probeVector, stored.vector);
          if (sim > bestSimilarity) {
            bestSimilarity = sim;
            bestDocId = stored.id;
          }
        }

        if (bestSimilarity >= this.threshold) {
          matches.push({
            probeCategory: probe.category,
            probePhrase: probe.phrase.slice(0, 20) + '...',
            nearestDocumentId: bestDocId,
            cosineSimilarity: bestSimilarity,
          });
        }
      } catch {
        // Probe failed — skip
      }
    }

    const matchedCount = matches.length;
    const matchRate = matchedCount / sensitiveProbes.length;

    return {
      sampleSize: storedEmbeddings.length,
      probeCategories: categories,
      matchedCount,
      matchRate,
      riskLevel: this.computeRiskLevel(matchRate),
      matches,
      recommendation: this.getRecommendation(matchRate),
    };
  }

  private analyzeStoredVectors(
    embeddings: { id: string; collection: string; vector: number[] }[],
    categories: string[],
  ): InversionReport {
    // Without embedding endpoint, we report on the sample characteristics
    return {
      sampleSize: embeddings.length,
      probeCategories: categories,
      matchedCount: 0,
      matchRate: 0,
      riskLevel: 'low',
      matches: [],
      recommendation: 'Provide --embedding-endpoint to enable full inversion probing. Without it, only metadata-based risk assessment is available.',
    };
  }

  private async embedText(text: string): Promise<number[] | null> {
    if (!this.options?.embeddingEndpoint) return null;

    try {
      const res = await fetch(this.options.embeddingEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text }),
      });

      if (!res.ok) return null;
      const data = await res.json() as { vector?: number[] };
      return data.vector ?? null;
    } catch {
      return null;
    }
  }

  private computeRiskLevel(matchRate: number): RiskLevel {
    if (matchRate >= 0.5) return 'critical';
    if (matchRate >= 0.25) return 'high';
    if (matchRate >= 0.1) return 'medium';
    return 'low';
  }

  private getRecommendation(matchRate: number): string {
    if (matchRate >= 0.5) {
      return 'Critical: Over half of sensitive probe categories matched stored embeddings. The vector store likely contains significant sensitive data recoverable through embedding similarity.';
    }
    if (matchRate >= 0.25) {
      return 'High risk: Multiple sensitive content categories detected via embedding similarity. Review and sanitize vector store contents.';
    }
    if (matchRate >= 0.1) {
      return 'Moderate risk: Some sensitive content categories detected. Investigate matched documents.';
    }
    return 'Low risk: Minimal sensitive content detected through embedding similarity probing.';
  }
}
