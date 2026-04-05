import type { MemorySource, SourceType } from '../types.js';
import { stat } from 'node:fs/promises';

const TYPE_WEIGHTS: Record<SourceType, number> = {
  'agent-config': 100,
  'mcp-config': 100,
  'memory-file': 60,
  'chat-history': 60,
  'tool-log': 40,
  'git-commit': 20,
  'vector-chroma': 20,
  'vector-pinecone': 20,
  'vector-pgvector': 20,
};

export async function prioritizeSources(sources: MemorySource[]): Promise<MemorySource[]> {
  // Score each source
  const scored = await Promise.all(sources.map(async s => {
    let score = TYPE_WEIGHTS[s.type] ?? 10;
    // Boost recently modified files
    try {
      const stats = await stat(s.path);
      const age = Date.now() - stats.mtimeMs;
      const sevenDays = 7 * 24 * 60 * 60 * 1000;
      if (age < sevenDays) score += 80;
    } catch { /* skip */ }
    return { source: s, score };
  }));

  scored.sort((a, b) => b.score - a.score);
  return scored.map(s => s.source);
}

/** Apply timeout budget — returns sources to scan within budget */
export function applyTimeout(sources: MemorySource[], timeoutMs: number, startTime: number): { toScan: MemorySource[]; skipped: MemorySource[] } {
  const elapsed = Date.now() - startTime;
  if (elapsed >= timeoutMs) return { toScan: [], skipped: sources };
  return { toScan: sources, skipped: [] }; // actual timeout checked per-source in scanner
}
