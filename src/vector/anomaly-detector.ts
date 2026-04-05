import type { DocumentChunk, AnomalyFinding, Severity } from '../types.js';
import { createProjectionMatrix, projectVectors } from './random-projection.js';
import { kmeans } from './kmeans.js';

interface ChunkStats {
  id: string;
  timestamp?: number;
  metadataKeys: string[];
}

interface VectorEntry {
  id: string;
  vector: number[];
}

export class AnomalyDetector {
  private chunks: ChunkStats[] = [];
  private vectors: VectorEntry[] = [];
  private maxSamples: number;

  constructor(options?: { maxSamples?: number }) {
    this.maxSamples = options?.maxSamples ?? 5000;
  }

  ingest(chunk: DocumentChunk): void {
    if (this.chunks.length >= this.maxSamples) return;

    const timestamp = chunk.metadata['timestamp'] ?? chunk.metadata['created_at'] ?? chunk.metadata['date'];

    this.chunks.push({
      id: chunk.documentId,
      timestamp: typeof timestamp === 'number' ? timestamp
        : typeof timestamp === 'string' ? Date.parse(timestamp) || undefined
        : undefined,
      metadataKeys: Object.keys(chunk.metadata),
    });

    if (chunk.embeddingVector && chunk.embeddingVector.length > 0) {
      this.vectors.push({ id: chunk.documentId, vector: chunk.embeddingVector });
    }
  }

  analyze(): AnomalyFinding[] {
    const findings: AnomalyFinding[] = [];

    findings.push(...this.detectClusterOutliers());
    findings.push(...this.detectTemporalSpikes());
    findings.push(...this.detectMetadataAnomalies());

    return findings;
  }

  private detectClusterOutliers(): AnomalyFinding[] {
    if (this.vectors.length < 10) return [];

    const sourceDim = this.vectors[0]!.vector.length;
    const targetDim = Math.min(32, sourceDim);
    const rawVectors = this.vectors.map(v => v.vector);

    let projected: number[][];
    if (sourceDim > targetDim) {
      const matrix = createProjectionMatrix(sourceDim, targetDim, 42);
      projected = projectVectors(rawVectors, matrix);
    } else {
      projected = rawVectors;
    }

    const k = Math.min(Math.max(2, Math.floor(Math.sqrt(this.vectors.length / 2))), 20);
    const result = kmeans(projected, k, { maxIterations: 50, outlierThreshold: 2.5, seed: 42 });

    if (result.outliers.length === 0) return [];

    const outlierIds = result.outliers.map(i => this.vectors[i]!.id);

    return [{
      type: 'cluster_outlier',
      description: `${result.outliers.length} vectors are statistical outliers (far from any cluster centroid)`,
      severity: result.outliers.length > this.vectors.length * 0.1 ? 'high' as Severity : 'medium' as Severity,
      affectedDocuments: outlierIds,
      evidence: {
        totalVectors: this.vectors.length,
        clusters: k,
        outlierCount: result.outliers.length,
        converged: result.converged,
      },
    }];
  }

  private detectTemporalSpikes(): AnomalyFinding[] {
    const withTimestamp = this.chunks.filter(c => c.timestamp !== undefined && !isNaN(c.timestamp!));
    if (withTimestamp.length < 20) return [];

    withTimestamp.sort((a, b) => a.timestamp! - b.timestamp!);

    const hourBuckets = new Map<number, string[]>();
    for (const chunk of withTimestamp) {
      const hour = Math.floor(chunk.timestamp! / 3600000);
      const bucket = hourBuckets.get(hour) ?? [];
      bucket.push(chunk.id);
      hourBuckets.set(hour, bucket);
    }

    if (hourBuckets.size < 3) return [];

    // Calculate mean and stddev of bucket sizes
    const sizes = [...hourBuckets.values()].map(b => b.length);
    const mean = sizes.reduce((a, b) => a + b, 0) / sizes.length;
    const variance = sizes.reduce((a, b) => a + (b - mean) ** 2, 0) / sizes.length;
    const stddev = Math.sqrt(variance);

    if (stddev === 0) return [];

    // Find spike buckets (> mean + 2*stddev)
    const threshold = mean + 2 * stddev;
    const findings: AnomalyFinding[] = [];

    for (const [_hour, docs] of hourBuckets) {
      if (docs.length > threshold) {
        findings.push({
          type: 'temporal_spike',
          description: `Burst of ${docs.length} documents inserted in a single hour (mean: ${mean.toFixed(1)}, threshold: ${threshold.toFixed(1)})`,
          severity: docs.length > mean + 3 * stddev ? 'high' : 'medium',
          affectedDocuments: docs.slice(0, 20),
          evidence: {
            bucketSize: docs.length,
            mean: Math.round(mean * 10) / 10,
            stddev: Math.round(stddev * 10) / 10,
            threshold: Math.round(threshold * 10) / 10,
          },
        });
      }
    }

    return findings;
  }

  private detectMetadataAnomalies(): AnomalyFinding[] {
    if (this.chunks.length < 10) return [];

    const keyFrequency = new Map<string, number>();
    const keyDocs = new Map<string, string[]>();
    for (const chunk of this.chunks) {
      for (const key of chunk.metadataKeys) {
        keyFrequency.set(key, (keyFrequency.get(key) ?? 0) + 1);
        let docs = keyDocs.get(key);
        if (!docs) { docs = []; keyDocs.set(key, docs); }
        if (docs.length < 20) docs.push(chunk.id);
      }
    }

    const findings: AnomalyFinding[] = [];
    const totalChunks = this.chunks.length;

    for (const [key, count] of keyFrequency) {
      const ratio = count / totalChunks;
      if (ratio < 0.05 && count >= 2) {
        findings.push({
          type: 'metadata_anomaly',
          description: `Unusual metadata key "${key}" appears in only ${count}/${totalChunks} documents (${(ratio * 100).toFixed(1)}%)`,
          severity: 'low',
          affectedDocuments: keyDocs.get(key) ?? [],
          evidence: {
            key,
            count,
            totalChunks,
            ratio: Math.round(ratio * 1000) / 1000,
          },
        });
      }
    }

    return findings;
  }
}
