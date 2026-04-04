import type { TextChunk } from '../types.js';
import { shannonEntropy } from '../detectors/entropy-detector.js';

const DEFAULT_THRESHOLD = 4.0;

/** Lines matching these patterns are NEVER filtered regardless of entropy
 *  (they may contain secrets embedded in low-entropy natural language) */
const SECRET_HINT_PATTERNS = /(?:password|passwd|secret|token|key|credential|auth|bearer|api[_-]?key|access[_-]?key)\s*[:=]/i;

/**
 * Filter a TextChunk by line-level entropy. Returns a new chunk with
 * low-entropy lines replaced by empty strings (preserving line numbers).
 * Only filters for secret-type patterns — PII patterns always run on all content.
 *
 * Lines containing secret-hint keywords (password=, key=, token=, etc.)
 * are ALWAYS preserved to prevent false negatives on secrets embedded in
 * natural language text.
 */
export function entropyFilter(chunk: TextChunk, threshold: number = DEFAULT_THRESHOLD): TextChunk {
  const lines = chunk.text.split('\n');
  const filteredLines = lines.map(line => {
    if (line.trim().length < 10) return line; // keep short lines
    if (SECRET_HINT_PATTERNS.test(line)) return line; // ALWAYS keep secret-like lines
    const entropy = shannonEntropy(line);
    return entropy >= threshold ? line : ''; // blank out low-entropy lines
  });

  return {
    ...chunk,
    text: filteredLines.join('\n'),
    metadata: { ...chunk.metadata, entropyFiltered: true },
  };
}

/** Count how many lines were filtered (for metrics) */
export function countFilteredLines(original: string, filtered: string): { total: number; skipped: number } {
  const origLines = original.split('\n');
  const filtLines = filtered.split('\n');
  let skipped = 0;
  for (let i = 0; i < origLines.length; i++) {
    if ((origLines[i]?.trim().length ?? 0) >= 10 && filtLines[i] === '') skipped++;
  }
  return { total: origLines.length, skipped };
}
