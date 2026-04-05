/**
 * Gaussian random projection for dimensionality reduction.
 * Reduces high-dimensional vectors (e.g. 1536-dim embeddings) to a lower
 * targetDim (default 32) while approximately preserving distances
 * (Johnson-Lindenstrauss lemma).
 *
 * Uses Box-Muller transform for Gaussian random numbers.
 * Supports a deterministic seed via a simple LCG PRNG for reproducible tests.
 * Projection matrix entries are scaled by 1/sqrt(targetDim).
 */

import { makePrng } from './prng.js';

function boxMuller(rand: () => number): () => number {
  let spare: number | null = null;

  return (): number => {
    if (spare !== null) {
      const value = spare;
      spare = null;
      return value;
    }

    let u: number, v: number;
    do {
      u = rand();
    } while (u === 0); // ensure u is in (0, 1]
    do {
      v = rand();
    } while (v === 0);

    const mag = Math.sqrt(-2 * Math.log(u));
    spare = mag * Math.sin(2 * Math.PI * v);
    return mag * Math.cos(2 * Math.PI * v);
  };
}

/**
 * Generate a random projection matrix of shape (targetDim x sourceDim).
 * Each entry is drawn from N(0, 1) and the matrix is scaled by
 * 1/sqrt(targetDim) to preserve expected squared distances.
 *
 * @param sourceDim  Number of dimensions in the input vectors.
 * @param targetDim  Number of dimensions in the projected vectors (default 32).
 * @param seed       Optional seed for reproducible output.
 */
export function createProjectionMatrix(
  sourceDim: number,
  targetDim: number = 32,
  seed?: number,
): number[][] {
  const rand = seed !== undefined ? makePrng(seed) : Math.random;
  const gaussian = boxMuller(rand);
  const scale = 1 / Math.sqrt(targetDim);

  const matrix: number[][] = [];
  for (let i = 0; i < targetDim; i++) {
    const row: number[] = new Array(sourceDim) as number[];
    for (let j = 0; j < sourceDim; j++) {
      row[j] = gaussian() * scale;
    }
    matrix.push(row);
  }
  return matrix;
}

/**
 * Project a set of vectors from sourceDim to targetDim using the given matrix.
 * Each row of `matrix` is a projection vector; the output for each input
 * vector v is [row_0 · v, row_1 · v, ..., row_{targetDim-1} · v].
 *
 * @param vectors  Array of input vectors, each of length sourceDim.
 * @param matrix   Projection matrix (targetDim x sourceDim).
 */
export function projectVectors(vectors: number[][], matrix: number[][]): number[][] {
  const targetDim = matrix.length;
  return vectors.map((vec) => {
    const out: number[] = new Array(targetDim) as number[];
    for (let i = 0; i < targetDim; i++) {
      const row = matrix[i] ?? [];
      let sum = 0;
      for (let j = 0; j < vec.length; j++) {
        sum += (row[j] ?? 0) * (vec[j] ?? 0);
      }
      out[i] = sum;
    }
    return out;
  });
}
