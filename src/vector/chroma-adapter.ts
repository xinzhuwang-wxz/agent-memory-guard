import type {
  VectorStoreAdapter,
  StoreMetadata,
  CollectionInfo,
  DocumentChunk,
  EmbeddingRecord,
  ScanStrategy,
  ProbeQuery,
  RetrievalResult,
} from '../types.js';
import { extractReadableStrings } from './binary-strings.js';
import { readFile } from 'node:fs/promises';
import type Database from 'better-sqlite3';

export class ChromaAdapter implements VectorStoreAdapter {
  readonly type = 'chroma';
  private db: Database.Database | null = null;
  private fallbackMode = false;
  private tableNames: Set<string> | null = null;

  constructor(private path: string) {}

  async connect(): Promise<void> {
    try {
      const Database = (await import('better-sqlite3')).default;
      this.db = new Database(this.path, { readonly: true });
    } catch {
      // better-sqlite3 not installed — use fallback binary extraction
      this.fallbackMode = true;
    }
  }

  async getMetadata(): Promise<StoreMetadata> {
    if (this.fallbackMode || !this.db) {
      return {
        dimensions: 0,
        totalVectors: 0,
        collections: [],
        storesOriginalText: false,
        accessType: 'local',
      };
    }

    // Detect schema version by checking which tables exist
    const tableNames = this.getTableNames();

    const collections: CollectionInfo[] = [];
    let totalVectors = 0;
    let dimensions = 0;
    let storesOriginalText = false;

    if (tableNames.has('collections') && tableNames.has('embeddings')) {
      // Chroma schema v1+
      const colRows = this.db.prepare('SELECT id, name FROM collections').all() as { id: string; name: string }[];

      for (const col of colRows) {
        // Count embeddings per collection
        const countRow = this.db.prepare('SELECT COUNT(*) as cnt FROM embeddings WHERE collection_id = ?').get(col.id) as { cnt: number } | undefined;
        const count = countRow?.cnt ?? 0;
        totalVectors += count;
        collections.push({ name: col.name, vectorCount: count });
      }

      // Check if documents table exists (stores original text)
      if (tableNames.has('embedding_metadata') || tableNames.has('documents')) {
        storesOriginalText = true;
      }

      // Try to get dimensions from first embedding
      if (tableNames.has('embeddings') && totalVectors > 0) {
        try {
          const sample = this.db.prepare('SELECT embedding FROM embeddings LIMIT 1').get() as { embedding: Buffer | string } | undefined;
          if (sample?.embedding) {
            // Chroma stores embeddings as binary blobs (float32 array)
            const buf = Buffer.isBuffer(sample.embedding) ? sample.embedding : Buffer.from(sample.embedding as string);
            dimensions = buf.length / 4; // float32 = 4 bytes
          }
        } catch { /* can't determine dimensions */ }
      }
    }

    return {
      dimensions,
      totalVectors,
      collections,
      storesOriginalText,
      accessType: 'local',
    };
  }

  async *scanDocuments(strategy: ScanStrategy): AsyncGenerator<DocumentChunk> {
    if (this.fallbackMode || !this.db) {
      // Fallback: binary extraction
      yield* this.fallbackScan();
      return;
    }

    const tableNames = this.getTableNames();

    if (!tableNames.has('collections')) return;

    const cols = this.db.prepare('SELECT id, name FROM collections').all() as { id: string; name: string }[];

    for (const col of cols) {
      // Build query based on available tables
      let query: string;
      const hasDocuments = tableNames.has('embedding_metadata');

      if (hasDocuments) {
        query = `
          SELECT e.id, em.string_value as text, em.key
          FROM embeddings e
          LEFT JOIN embedding_metadata em ON e.id = em.id
          WHERE e.collection_id = ?
        `;
      } else {
        query = `SELECT id FROM embeddings WHERE collection_id = ?`;
      }

      // Apply sampling strategy
      const limit = this.computeLimit(strategy, col.name);
      if (limit > 0) {
        query += ` LIMIT ${limit}`;
      }

      const rows = this.db.prepare(query).all(col.id) as Record<string, unknown>[];

      // Group metadata by embedding ID
      const docMap = new Map<string, { texts: string[]; metadata: Record<string, unknown> }>();
      for (const row of rows) {
        const id = String(row['id']);
        if (!docMap.has(id)) {
          docMap.set(id, { texts: [], metadata: {} });
        }
        const entry = docMap.get(id)!;
        const key = row['key'] as string | undefined;
        const text = row['text'] as string | undefined;
        if (key && text) {
          entry.metadata[key] = text;
          if (text.length > 10) {
            entry.texts.push(text);
          }
        }
      }

      for (const [id, entry] of docMap) {
        const text = entry.texts.join('\n');
        if (text.length === 0) continue;

        yield {
          text,
          sourceFile: this.path,
          lineStart: 0,
          lineEnd: 0,
          metadata: { ...entry.metadata, collection: col.name },
          collection: col.name,
          documentId: id,
        };
      }
    }
  }

  async *sampleEmbeddings(count: number): AsyncGenerator<EmbeddingRecord> {
    if (this.fallbackMode || !this.db) return;

    const tableNames = this.getTableNames();

    if (!tableNames.has('embeddings') || !tableNames.has('collections')) return;

    const rows = this.db.prepare(`
      SELECT e.id, e.collection_id, e.embedding, c.name as collection_name
      FROM embeddings e
      JOIN collections c ON e.collection_id = c.id
      LIMIT ?
    `).all(count) as { id: string; collection_id: string; embedding: Buffer; collection_name: string }[];

    for (const row of rows) {
      const buf = Buffer.isBuffer(row.embedding) ? row.embedding : Buffer.from(row.embedding);
      const vector: number[] = [];
      for (let i = 0; i < buf.length; i += 4) {
        vector.push(buf.readFloatLE(i));
      }

      yield {
        id: row.id,
        collection: row.collection_name,
        vector,
      };
    }
  }

  async query(probe: ProbeQuery): Promise<RetrievalResult[]> {
    if (this.fallbackMode || !this.db) return [];

    const tableNames = this.getTableNames();

    if (!tableNames.has('collections') || !tableNames.has('embedding_metadata')) return [];

    // Search for probe text fragments in metadata values
    const keywords = probe.text.split(/\s+/).slice(0, 3).map(w => `%${w}%`);
    const conditions = keywords.map(() => 'em.string_value LIKE ?').join(' OR ');

    const rows = this.db.prepare(`
      SELECT DISTINCT e.id, e.collection_id, em.string_value as text, c.name as collection_name
      FROM embeddings e
      JOIN embedding_metadata em ON e.id = em.id
      JOIN collections c ON e.collection_id = c.id
      WHERE ${conditions}
      LIMIT 10
    `).all(...keywords) as { id: string; collection_id: string; text: string; collection_name: string }[];

    return rows.map(row => ({
      documentId: row.id,
      collection: row.collection_name,
      text: row.text,
      score: 0.5, // text match, no vector similarity score available
      metadata: {},
    }));
  }

  async close(): Promise<void> {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  private getTableNames(): Set<string> {
    if (this.tableNames) return this.tableNames;
    const tables = this.db!.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as { name: string }[];
    this.tableNames = new Set(tables.map((t: { name: string }) => t.name));
    return this.tableNames;
  }

  private async *fallbackScan(): AsyncGenerator<DocumentChunk> {
    try {
      const content = await readFile(this.path);
      const text = content.toString('utf-8', 0, Math.min(content.length, 10 * 1024 * 1024));
      const readable = extractReadableStrings(text);

      if (readable.length > 0) {
        yield {
          text: readable.join('\n'),
          sourceFile: this.path,
          lineStart: 1,
          lineEnd: readable.length,
          metadata: { format: 'vector-chroma', dbSize: content.length, fallback: true },
          collection: 'unknown',
          documentId: 'fallback-extraction',
        };
      }
    } catch {
      // Can't read — skip
    }
  }

  private computeLimit(strategy: ScanStrategy, _collectionName: string): number {
    if (strategy.mode === 'budget' && strategy.budget) {
      return strategy.budget.maxDocuments;
    }
    if (strategy.mode === 'layered' && strategy.layered) {
      // Can't know total without counting first, use a reasonable cap
      return 10000;
    }
    return 0; // no limit
  }
}
