import type { VectorStoreAdapter } from '../types.js';

export interface VectorStoreConfig {
  type: string;
  path?: string;
  key?: string;
  index?: string;
  connectionString?: string;
  table?: string;
  embeddingColumn?: string;
  textColumn?: string;
}

export class AdapterFactory {
  static async create(config: VectorStoreConfig): Promise<VectorStoreAdapter> {
    // Resolve ${ENV_VAR} references in string values
    const resolved = resolveEnvVars(config);

    switch (resolved.type) {
      case 'chroma': {
        if (!resolved.path) throw new Error('ChromaAdapter requires "path" in config');
        const { ChromaAdapter } = await import('./chroma-adapter.js');
        return new ChromaAdapter(resolved.path);
      }
      case 'pinecone': {
        if (!resolved.key) throw new Error('PineconeAdapter requires "key" in config');
        if (!resolved.index) throw new Error('PineconeAdapter requires "index" in config');
        const { PineconeAdapter } = await import('./pinecone-adapter.js');
        return new PineconeAdapter(resolved.key, resolved.index);
      }
      case 'pgvector': {
        if (!resolved.connectionString) throw new Error('PgvectorAdapter requires "connectionString" in config');
        if (!resolved.table) throw new Error('PgvectorAdapter requires "table" in config');
        const { PgvectorAdapter } = await import('./pgvector-adapter.js');
        return new PgvectorAdapter(
          resolved.connectionString,
          resolved.table,
          resolved.embeddingColumn ?? 'embedding',
          resolved.textColumn ?? 'content',
        );
      }
      default:
        throw new Error(`Unknown vector store type: ${resolved.type}`);
    }
  }
}

function resolveEnvVars(config: VectorStoreConfig): VectorStoreConfig {
  const resolved = { ...config };
  for (const [key, value] of Object.entries(resolved)) {
    if (typeof value === 'string' && value.includes('${')) {
      (resolved as Record<string, unknown>)[key] = value.replace(
        /\$\{([^}]+)\}/g,
        (_, envVar: string) => process.env[envVar] ?? `\${${envVar}}`,
      );
    }
  }
  return resolved;
}
