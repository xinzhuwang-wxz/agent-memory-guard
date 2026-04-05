/** Simple LCG PRNG (Knuth / Numerical Recipes constants, 32-bit output). Returns floats in [0, 1). */
export function makePrng(seed: number): () => number {
  let state = seed >>> 0;
  return (): number => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}
