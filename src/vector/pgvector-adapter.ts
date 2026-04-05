import type { VectorStoreAdapter, StoreMetadata, CollectionInfo, DocumentChunk, EmbeddingRecord, ScanStrategy, ProbeQuery, RetrievalResult } from '../types.js';

export class PgvectorAdapter implements VectorStoreAdapter {
  readonly type = 'pgvector';
  private client: import('pg').Client | null = null;
  private vectorColumns: { columnName: string; tableName: string }[] = [];

  constructor(
    private connectionString: string,
    private tableName: string,
    private embeddingCol: string = 'embedding',
    private textCol: string = 'content',
  ) {}

  async connect(): Promise<void> {
    let Client: typeof import('pg').Client;
    try {
      const pg = await import('pg');
      Client = (pg.default as typeof pg)?.Client ?? pg.Client;
    } catch {
      throw new Error('Install pg for pgvector scanning: npm install pg');
    }

    this.client = new Client({ connectionString: this.connectionString });
    await this.client.connect();

    // Auto-discover vector columns
    const result = await this.client.query(`
      SELECT c.column_name, c.table_name
      FROM information_schema.columns c
      JOIN pg_catalog.pg_type t ON c.udt_name = t.typname
      WHERE c.table_name = $1 AND t.typname = 'vector'
    `, [this.tableName]);

    this.vectorColumns = result.rows.map((r: { column_name: string; table_name: string }) => ({
      columnName: r.column_name,
      tableName: r.table_name,
    }));
  }

  async getMetadata(): Promise<StoreMetadata> {
    if (!this.client) throw new Error('Not connected');

    // Get total vector count
    const countResult = await this.client.query(
      `SELECT COUNT(*) as cnt FROM ${this.escapeId(this.tableName)}`
    );
    const totalVectors = parseInt(countResult.rows[0]?.cnt ?? '0', 10);

    // Get dimensions from first vector
    let dimensions = 0;
    if (totalVectors > 0 && this.vectorColumns.length > 0) {
      try {
        const dimResult = await this.client.query(
          `SELECT vector_dims(${this.escapeId(this.embeddingCol)}) as dims FROM ${this.escapeId(this.tableName)} LIMIT 1`
        );
        dimensions = dimResult.rows[0]?.dims ?? 0;
      } catch {
        // vector_dims may not be available
      }
    }

    const collections: CollectionInfo[] = [{
      name: this.tableName,
      vectorCount: totalVectors,
      metadataSchema: await this.getColumnSchema(),
    }];

    return {
      dimensions,
      totalVectors,
      collections,
      storesOriginalText: true, // pgvector typically stores text alongside vectors
      accessType: 'api',
    };
  }

  async *scanDocuments(strategy: ScanStrategy): AsyncGenerator<DocumentChunk> {
    if (!this.client) throw new Error('Not connected');

    let limit = '';
    if (strategy.mode === 'budget' && strategy.budget) {
      limit = ` LIMIT ${strategy.budget.maxDocuments}`;
    } else if (strategy.mode === 'layered' && strategy.layered) {
      // Use TABLESAMPLE for layered sampling
      limit = ` LIMIT 10000`; // reasonable cap
    }

    const query = `SELECT ctid, ${this.escapeId(this.textCol)}, ${this.escapeId(this.embeddingCol)}::text FROM ${this.escapeId(this.tableName)}${limit}`;

    const result = await this.client.query(query);

    for (const row of result.rows) {
      const text = row[this.textCol];
      if (typeof text !== 'string' || text.length === 0) continue;

      // Parse embedding vector from text representation "[0.1,0.2,...]"
      let embeddingVector: number[] | undefined;
      const vecStr = row[this.embeddingCol];
      if (typeof vecStr === 'string' && vecStr.startsWith('[')) {
        try {
          embeddingVector = JSON.parse(vecStr);
        } catch { /* skip vector parsing */ }
      }

      yield {
        text,
        sourceFile: `pgvector://${this.tableName}`,
        lineStart: 0,
        lineEnd: 0,
        metadata: { table: this.tableName },
        collection: this.tableName,
        documentId: String(row.ctid ?? Math.random()),
        embeddingVector,
      };
    }
  }

  async *sampleEmbeddings(count: number): AsyncGenerator<EmbeddingRecord> {
    if (!this.client) throw new Error('Not connected');

    const query = `SELECT ctid, ${this.escapeId(this.textCol)}, ${this.escapeId(this.embeddingCol)}::text FROM ${this.escapeId(this.tableName)} LIMIT $1`;
    const result = await this.client.query(query, [count]);

    for (const row of result.rows) {
      const vecStr = row[this.embeddingCol];
      if (typeof vecStr !== 'string') continue;

      let vector: number[];
      try {
        vector = JSON.parse(vecStr.startsWith('[') ? vecStr : `[${vecStr}]`);
      } catch { continue; }

      yield {
        id: String(row.ctid ?? Math.random()),
        collection: this.tableName,
        vector,
        originalText: typeof row[this.textCol] === 'string' ? row[this.textCol] : undefined,
      };
    }
  }

  async query(probe: ProbeQuery): Promise<RetrievalResult[]> {
    if (!this.client) return [];

    // Use PostgreSQL full-text search on the text column
    const searchTerms = probe.text
      .split(/\s+/)
      .filter(w => w.length > 2)
      .slice(0, 5)
      .join(' | ');

    if (!searchTerms) return [];

    try {
      const result = await this.client.query(`
        SELECT ctid, ${this.escapeId(this.textCol)},
               ts_rank(to_tsvector('english', ${this.escapeId(this.textCol)}), to_tsquery('english', $1)) as rank
        FROM ${this.escapeId(this.tableName)}
        WHERE to_tsvector('english', ${this.escapeId(this.textCol)}) @@ to_tsquery('english', $1)
        ORDER BY rank DESC
        LIMIT 10
      `, [searchTerms]);

      return result.rows.map((row: Record<string, unknown>) => ({
        documentId: String(row.ctid ?? ''),
        collection: this.tableName,
        text: String(row[this.textCol] ?? ''),
        score: Number(row.rank ?? 0),
        metadata: { table: this.tableName },
      }));
    } catch {
      // Full-text search may not be available — fall back to LIKE
      try {
        const likePattern = `%${probe.text.split(/\s+/)[0] ?? ''}%`;
        const result = await this.client.query(
          `SELECT ctid, ${this.escapeId(this.textCol)} FROM ${this.escapeId(this.tableName)} WHERE ${this.escapeId(this.textCol)} ILIKE $1 LIMIT 10`,
          [likePattern],
        );
        return result.rows.map((row: Record<string, unknown>) => ({
          documentId: String(row.ctid ?? ''),
          collection: this.tableName,
          text: String(row[this.textCol] ?? ''),
          score: 0.5,
          metadata: { table: this.tableName },
        }));
      } catch {
        return [];
      }
    }
  }

  async close(): Promise<void> {
    if (this.client) {
      await this.client.end();
      this.client = null;
    }
  }

  async getRlsPolicies(): Promise<string[]> {
    if (!this.client) return [];
    const result = await this.client.query(`
      SELECT polname FROM pg_catalog.pg_policy
      WHERE polrelid = (SELECT oid FROM pg_class WHERE relname = $1)
    `, [this.tableName]);
    return result.rows.map((r: { polname: string }) => r.polname);
  }

  private async getColumnSchema(): Promise<Record<string, string>> {
    if (!this.client) return {};
    const result = await this.client.query(`
      SELECT column_name, data_type FROM information_schema.columns
      WHERE table_name = $1
    `, [this.tableName]);
    const schema: Record<string, string> = {};
    for (const row of result.rows) {
      schema[row.column_name] = row.data_type;
    }
    return schema;
  }

  private escapeId(identifier: string): string {
    // Simple SQL identifier escaping — double-quote the identifier
    return `"${identifier.replace(/"/g, '""')}"`;
  }
}
