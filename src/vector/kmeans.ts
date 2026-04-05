/**
 * Lightweight k-means clustering with k-means++ initialisation and
 * outlier detection.  Operates on pre-projected (low-dim) vectors so
 * the inner loops are cheap.
 */

import { makePrng } from './prng.js';

export interface KMeansResult {
  /** Cluster index assigned to each input vector. */
  assignments: number[];
  /** Final centroid position for each cluster. */
  centroids: number[][];
  /** Indices of vectors whose distance to their centroid exceeds the
   *  outlierThreshold multiple of the mean centroid distance. */
  outliers: number[];
  /** True when assignments did not change on the final iteration. */
  converged: boolean;
}

function squaredDistance(a: number[], b: number[]): number {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    sum += diff * diff;
  }
  return sum;
}

function euclidean(a: number[], b: number[]): number {
  return Math.sqrt(squaredDistance(a, b));
}

/**
 * k-means++ seeding: choose k centroids from the input vectors with
 * probability proportional to squared distance from the nearest already-
 * chosen centroid.
 */
function kmeansppInit(
  vectors: number[][],
  k: number,
  rand: () => number,
): number[][] {
  const n = vectors.length;
  const centroids: number[][] = [];

  // First centroid chosen uniformly at random.
  const firstIdx = Math.floor(rand() * n);
  centroids.push([...(vectors[firstIdx] ?? [])]);

  for (let c = 1; c < k; c++) {
    // Compute squared distances to nearest centroid.
    const distSq: number[] = vectors.map((v) => {
      let minD = Infinity;
      for (const centroid of centroids) {
        const d = squaredDistance(v, centroid);
        if (d < minD) minD = d;
      }
      return minD;
    });

    const total = distSq.reduce((s, d) => s + d, 0);

    // Pick next centroid proportional to distSq.
    let target = rand() * total;
    let chosen = n - 1;
    for (let i = 0; i < n; i++) {
      target -= distSq[i] ?? 0;
      if (target <= 0) {
        chosen = i;
        break;
      }
    }
    centroids.push([...(vectors[chosen] ?? [])]);
  }

  return centroids;
}

/** Recompute the mean of the vectors at the given indices. */
function computeMean(vectors: number[][], indices: number[]): number[] | null {
  if (indices.length === 0) return null;
  const dim = vectors[0]?.length ?? 0;
  const mean: number[] = new Array(dim).fill(0) as number[];
  for (const idx of indices) {
    const v = vectors[idx] ?? [];
    for (let d = 0; d < dim; d++) {
      (mean[d] as number) += v[d] ?? 0;
    }
  }
  for (let d = 0; d < dim; d++) {
    (mean[d] as number) /= indices.length;
  }
  return mean;
}

export interface KMeansOptions {
  maxIterations?: number;
  /** Vectors whose distance to their centroid exceeds this multiple of the
   *  mean centroid distance are flagged as outliers. Default: 2.5. */
  outlierThreshold?: number;
  seed?: number;
}

/**
 * Run k-means clustering on `vectors`.
 *
 * Degenerate case: if vectors.length < k, all vectors are placed in
 * cluster 0 and the function returns immediately with converged=true.
 */
export function kmeans(
  vectors: number[][],
  k: number,
  options: KMeansOptions = {},
): KMeansResult {
  const maxIterations = options.maxIterations ?? 50;
  const outlierThreshold = options.outlierThreshold ?? 2.5;
  const rand = options.seed !== undefined ? makePrng(options.seed) : Math.random;

  const n = vectors.length;

  // Degenerate: fewer vectors than clusters.
  if (n < k || n === 0) {
    return {
      assignments: vectors.map(() => 0),
      centroids: vectors.length > 0 ? [[...(vectors[0] ?? [])]] : [],
      outliers: [],
      converged: true,
    };
  }

  // Initialise centroids with k-means++.
  let centroids = kmeansppInit(vectors, k, rand);
  let assignments: number[] = new Array(n).fill(0) as number[];
  let converged = false;

  for (let iter = 0; iter < maxIterations; iter++) {
    // --- Assignment step ---
    const newAssignments: number[] = new Array(n).fill(0) as number[];
    for (let i = 0; i < n; i++) {
      let bestCluster = 0;
      let bestDist = Infinity;
      for (let c = 0; c < k; c++) {
        const d = squaredDistance(vectors[i] ?? [], centroids[c] ?? []);
        if (d < bestDist) {
          bestDist = d;
          bestCluster = c;
        }
      }
      newAssignments[i] = bestCluster;
    }

    // Check convergence.
    converged = newAssignments.every((a, i) => a === assignments[i]);
    assignments = newAssignments;

    // --- Update step ---
    for (let c = 0; c < k; c++) {
      const members = assignments
        .map((a, i) => (a === c ? i : -1))
        .filter((i) => i >= 0);

      if (members.length === 0) {
        // Empty cluster: reassign to the farthest point from any centroid.
        let farthestIdx = 0;
        let farthestDist = -1;
        for (let i = 0; i < n; i++) {
          let minDist = Infinity;
          for (let cc = 0; cc < k; cc++) {
            const d = squaredDistance(vectors[i] ?? [], centroids[cc] ?? []);
            if (d < minDist) minDist = d;
          }
          if (minDist > farthestDist) {
            farthestDist = minDist;
            farthestIdx = i;
          }
        }
        centroids[c] = [...(vectors[farthestIdx] ?? [])];
        assignments[farthestIdx] = c;
      } else {
        const mean = computeMean(vectors, members);
        if (mean !== null) {
          centroids[c] = mean;
        }
      }
    }

    if (converged) break;
  }

  // --- Outlier detection ---
  const distances: number[] = assignments.map((c, i) =>
    euclidean(vectors[i] ?? [], centroids[c] ?? []),
  );
  const meanDist = distances.reduce((s, d) => s + d, 0) / n;
  const threshold = outlierThreshold * meanDist;
  const outliers = distances
    .map((d, i) => (d > threshold ? i : -1))
    .filter((i) => i >= 0);

  return { assignments, centroids, outliers, converged };
}
