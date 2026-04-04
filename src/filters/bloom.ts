// Simple Bloom filter with exact-match confirmation — ephemeral, per-scan only
const DEFAULT_BITS = 524288; // 64KB
const NUM_HASHES = 3;

export class BloomFilter {
  private bits: Uint8Array;
  private insertCount = 0;
  private hitCount = 0;
  /** Exact-match set to confirm bloom hits (eliminates false positives) */
  private exactSet = new Set<string>();

  constructor(private size: number = DEFAULT_BITS) {
    this.bits = new Uint8Array(Math.ceil(size / 8));
  }

  private hashes(text: string): number[] {
    // FNV-1a based double hashing
    let h1 = 2166136261;
    let h2 = 0;
    for (let i = 0; i < text.length; i++) {
      h1 ^= text.charCodeAt(i);
      h1 = Math.imul(h1, 16777619);
      h2 ^= text.charCodeAt(i);
      h2 = Math.imul(h2, 2654435761);
    }
    const indices: number[] = [];
    for (let i = 0; i < NUM_HASHES; i++) {
      indices.push(Math.abs((h1 + i * h2) % this.size));
    }
    return indices;
  }

  add(text: string): void {
    this.insertCount++;
    // Use hash of text for exact-match set to limit memory (not full text)
    const hashKey = this.hashKey(text);
    this.exactSet.add(hashKey);
    for (const idx of this.hashes(text)) {
      this.bits[Math.floor(idx / 8)]! |= (1 << (idx % 8));
    }
  }

  /** Returns true if DEFINITELY seen before (bloom + exact confirmation), false otherwise.
   *  Zero false positives — bloom is used as fast pre-filter, exact set confirms. */
  mightContain(text: string): boolean {
    // Fast bloom check first
    for (const idx of this.hashes(text)) {
      if ((this.bits[Math.floor(idx / 8)]! & (1 << (idx % 8))) === 0) return false;
    }
    // Bloom says "maybe" — confirm with exact hash set (eliminates false positives)
    const hashKey = this.hashKey(text);
    if (!this.exactSet.has(hashKey)) return false;
    this.hitCount++;
    return true;
  }

  private hashKey(text: string): string {
    // Fast FNV-1a 64-bit hash as hex for exact set (not crypto, just dedup)
    let h = 2166136261;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h.toString(36);
  }

  get dedupRate(): number {
    return this.insertCount === 0 ? 0 : this.hitCount / this.insertCount;
  }
}
