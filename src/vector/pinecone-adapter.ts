import type { VectorStoreAdapter, StoreMetadata, CollectionInfo, DocumentChunk, EmbeddingRecord, ScanStrategy, ProbeQuery, RetrievalResult } from '../types.js';

export class PineconeAdapter implements VectorStoreAdapter {
  readonly type = 'pinecone';
  private baseUrl: string;
  private namespaces: Map<string, number> = new Map();
  private dimensions = 0;
  private zeroVector: number[] = [];
  private lastRequestTime = 0;

  constructor(
    private apiKey: string,
    private index: string,
  ) {
    // Accept full host URL or just index name
    this.baseUrl = index.includes('.')
      ? `https://${index}`
      : `https://${index}.svc.pinecone.io`;
  }

  async connect(): Promise<void> {
    const stats = await this.fetchApi('/describe_index_stats', {});
    const statsData = stats as { dimension?: number; namespaces?: Record<string, { vectorCount: number }> };
    this.dimensions = statsData.dimension ?? 0;
    this.namespaces.clear();
    for (const [ns, info] of Object.entries(statsData.namespaces ?? {})) {
      this.namespaces.set(ns, info.vectorCount);
    }
    if (this.namespaces.size === 0) {
      this.namespaces.set('', 0);
    }
    this.zeroVector = new Array(this.dimensions || 1536).fill(0);
  }

  async getMetadata(): Promise<StoreMetadata> {
    const collections: CollectionInfo[] = [];
    let totalVectors = 0;

    for (const [ns, count] of this.namespaces) {
      collections.push({
        name: ns || 'default',
        vectorCount: count,
      });
      totalVectors += count;
    }

    return {
      dimensions: this.dimensions,
      totalVectors,
      collections,
      storesOriginalText: false, // Pinecone stores metadata, not necessarily original text
      accessType: 'api',
    };
  }

  async *scanDocuments(strategy: ScanStrategy): AsyncGenerator<DocumentChunk> {
    const startTime = Date.now();
    let totalScanned = 0;

    for (const [ns, _count] of this.namespaces) {
      if (strategy.mode === 'budget' && strategy.budget) {
        if (totalScanned >= strategy.budget.maxDocuments) break;
        if ((Date.now() - startTime) / 1000 >= strategy.budget.maxTimeSeconds) break;
      }
      const topK = Math.min(
        strategy.mode === 'budget' && strategy.budget
          ? strategy.budget.maxDocuments - totalScanned
          : 1000,
        1000 // Pinecone max topK
      );

      await this.rateLimit();
      const result = await this.fetchApi('/query', {
        namespace: ns || undefined,
        topK,
        includeMetadata: true,
        includeValues: true,
        vector: this.zeroVector,
      });

      const matches = (result as { matches?: Array<{ id: string; score: number; values?: number[]; metadata?: Record<string, unknown> }> }).matches ?? [];

      for (const match of matches) {
        const textParts: string[] = [];
        const metadata = match.metadata ?? {};

        for (const [_key, value] of Object.entries(metadata)) {
          if (typeof value === 'string' && value.length > 10) {
            textParts.push(value);
          }
        }

        if (textParts.length === 0) continue;
        totalScanned++;

        yield {
          text: textParts.join('\n'),
          sourceFile: `pinecone://${this.index}/${ns}`,
          lineStart: 0,
          lineEnd: 0,
          metadata: { ...metadata, namespace: ns },
          collection: ns || 'default',
          documentId: match.id,
          embeddingVector: match.values,
        };
      }
    }
  }

  async *sampleEmbeddings(count: number): AsyncGenerator<EmbeddingRecord> {
    let sampled = 0;

    for (const [ns] of this.namespaces) {
      if (sampled >= count) break;
      const topK = Math.min(count - sampled, 100);

      await this.rateLimit();
      const result = await this.fetchApi('/query', {
        namespace: ns || undefined,
        topK,
        includeValues: true,
        includeMetadata: true,
        vector: this.zeroVector,
      });

      const matches = (result as { matches?: Array<{ id: string; values?: number[]; metadata?: Record<string, unknown> }> }).matches ?? [];

      for (const match of matches) {
        if (!match.values || sampled >= count) break;
        sampled++;

        const metadata = match.metadata ?? {};
        const originalText = Object.values(metadata).find(v => typeof v === 'string' && v.length > 10) as string | undefined;

        yield {
          id: match.id,
          collection: ns || 'default',
          vector: match.values,
          originalText,
        };
      }
    }
  }

  async query(probe: ProbeQuery): Promise<RetrievalResult[]> {
    // Pinecone requires vector-based queries; without an embedding endpoint we cannot
    // embed probe text into a vector. We use a zero-vector + client-side keyword
    // matching as a best-effort approximation. Results are less reliable than
    // adapters with text-search support (Chroma, pgvector).
    const results: RetrievalResult[] = [];

    for (const [ns] of this.namespaces) {
      await this.rateLimit();
      const result = await this.fetchApi('/query', {
        namespace: ns || undefined,
        topK: 10,
        includeMetadata: true,
        includeValues: false,
        vector: this.zeroVector,
      });

      const matches = (result as { matches?: Array<{ id: string; score: number; metadata?: Record<string, unknown> }> }).matches ?? [];

      for (const match of matches) {
        const metadata = match.metadata ?? {};
        const textParts: string[] = [];
        for (const value of Object.values(metadata)) {
          if (typeof value === 'string' && value.length > 10) {
            textParts.push(value);
          }
        }
        if (textParts.length === 0) continue;

        const text = textParts.join('\n');
        // Check if any probe keywords appear in the retrieved text
        const probeWords = probe.text.toLowerCase().split(/\s+/);
        const textLower = text.toLowerCase();
        const matchCount = probeWords.filter(w => textLower.includes(w)).length;
        const relevance = matchCount / probeWords.length;

        if (relevance > 0.1 || match.score > 0.5) {
          results.push({
            documentId: match.id,
            collection: ns || 'default',
            text,
            score: Math.max(relevance, match.score),
            metadata,
          });
        }
      }
    }

    return results.slice(0, 10);
  }

  async close(): Promise<void> {
    this.namespaces.clear();
  }

  private async rateLimit(): Promise<void> {
    const elapsed = Date.now() - this.lastRequestTime;
    if (elapsed < 1000) {
      await new Promise(resolve => setTimeout(resolve, 1000 - elapsed));
    }
    this.lastRequestTime = Date.now();
  }

  private async fetchApi(path: string, body: Record<string, unknown>): Promise<unknown> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: {
        'Api-Key': this.apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    if (!res.ok) {
      throw new Error(`Pinecone API error: ${res.status} ${res.statusText}`);
    }

    return res.json();
  }
}
