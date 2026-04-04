import type { MemorySource, TextChunk } from '../types.js';

// Dummy vector for metadata-only Pinecone queries (never mutated)
const ZERO_VECTOR = new Array(1536).fill(0);

/**
 * Scan Pinecone vector database for sensitive text in metadata.
 * Uses native fetch() — no SDK dependency.
 * Requires --pinecone-key and --pinecone-index flags.
 */
export async function discoverPinecone(key: string, index: string): Promise<MemorySource[]> {
  if (!key || !index) return [];

  return [{
    type: 'vector-pinecone',
    name: `pinecone:${index}`,
    path: `pinecone://${index}`,
    async *scan(): AsyncGenerator<TextChunk> {
      // Query Pinecone for vectors with metadata
      // Use the describe_index_stats endpoint first to get namespace info
      const baseUrl = `https://${index}.svc.pinecone.io`;

      const statsRes = await fetch(`${baseUrl}/describe_index_stats`, {
        method: 'POST',
        headers: { 'Api-Key': key, 'Content-Type': 'application/json' },
        body: '{}',
      });

      if (!statsRes.ok) {
        throw new Error(`Pinecone API error: ${statsRes.status}`);
      }

      const stats = await statsRes.json() as { namespaces?: Record<string, { vectorCount: number }> };

      // Query each namespace for vectors with metadata
      for (const ns of Object.keys(stats.namespaces ?? { '': { vectorCount: 0 } })) {
        const queryRes = await fetch(`${baseUrl}/query`, {
          method: 'POST',
          headers: { 'Api-Key': key, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            namespace: ns || undefined,
            topK: 100, // limit to 100 vectors per namespace
            includeMetadata: true,
            vector: ZERO_VECTOR,
          }),
        });

        if (!queryRes.ok) continue;

        const results = await queryRes.json() as { matches?: Array<{ metadata?: Record<string, unknown> }> };

        for (const match of results.matches ?? []) {
          if (!match.metadata) continue;
          const text = Object.values(match.metadata)
            .filter(v => typeof v === 'string' && v.length > 10)
            .join('\n');

          if (text.length > 0) {
            yield {
              text,
              sourceFile: `pinecone://${index}/${ns}`,
              lineStart: 1,
              lineEnd: text.split('\n').length,
              metadata: { format: 'vector-pinecone', namespace: ns },
            };
          }
        }
      }
    },
  }];
}
