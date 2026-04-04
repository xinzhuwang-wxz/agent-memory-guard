import type { TextChunk } from '../../types.js';

export class LLMBatcher {
  private chunks: TextChunk[] = [];

  constructor(private batchSize: number = 10) {}

  add(chunk: TextChunk): void {
    this.chunks.push(chunk);
  }

  getBatches(): TextChunk[][] {
    const batches: TextChunk[][] = [];
    for (let i = 0; i < this.chunks.length; i += this.batchSize) {
      batches.push(this.chunks.slice(i, i + this.batchSize));
    }
    return batches;
  }

  get count(): number { return this.chunks.length; }
  get batchCount(): number { return Math.ceil(this.chunks.length / this.batchSize); }
}
