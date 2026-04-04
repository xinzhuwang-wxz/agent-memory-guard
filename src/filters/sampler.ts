import { readFile, stat } from 'node:fs/promises';

const SIZE_THRESHOLD = 1024 * 1024; // 1MB
const HEAD_SIZE = 100 * 1024; // 100KB
const TAIL_SIZE = 100 * 1024;
const SAMPLE_SIZE = 10 * 1024; // 10KB per sample

export async function sampleFile(filePath: string): Promise<string | null> {
  const stats = await stat(filePath);
  if (stats.size <= SIZE_THRESHOLD) return null; // no sampling needed

  const fd = await readFile(filePath);
  const head = fd.subarray(0, HEAD_SIZE).toString('utf-8');
  const tail = fd.subarray(Math.max(0, fd.length - TAIL_SIZE)).toString('utf-8');

  const numSamples = Math.ceil(stats.size / (1024 * 1024)); // 1 sample per MB
  const middleRegion = fd.length - HEAD_SIZE - TAIL_SIZE;
  const samples: string[] = [];

  for (let i = 0; i < numSamples && middleRegion > 0; i++) {
    // Deterministic: evenly spaced samples across middle region (reproducible scans)
    const offset = HEAD_SIZE + Math.floor((i / numSamples) * middleRegion);
    const end = Math.min(offset + SAMPLE_SIZE, fd.length - TAIL_SIZE);
    samples.push(fd.subarray(offset, end).toString('utf-8'));
  }

  return [head, ...samples, tail].join('\n');
}

export function isSampled(fileSize: number): boolean {
  return fileSize > SIZE_THRESHOLD;
}
