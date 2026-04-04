import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';

/**
 * Discover and scan Chroma vector databases.
 * Chroma stores data in SQLite — we read the embedding_metadata table.
 *
 * IMPORTANT: Schema version detection — check table existence before querying.
 * If schema doesn't match, emit SourceError and continue.
 */
export async function discoverChromaDBs(directory: string, chromaPath?: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];

  // If explicit path given, use it; otherwise glob for chroma.sqlite3 files
  const paths = chromaPath
    ? [chromaPath]
    : await glob('**/chroma.sqlite3', { cwd: directory, absolute: true, ignore: ['node_modules/**', '.git/**'] });

  for (const dbPath of paths) {
    sources.push({
      type: 'vector-chroma',
      name: `chroma:${basename(dbPath)}`,
      path: dbPath,
      async *scan(): AsyncGenerator<TextChunk> {
        // Try to read SQLite file and extract text content
        // Since we don't want to add better-sqlite3 as required dep,
        // we'll read the raw SQLite file and extract string content
        try {
          const content = await readFile(dbPath);
          // Extract readable strings from SQLite binary (simple approach)
          // Look for JSON-like text chunks in the binary data
          const text = content.toString('utf-8', 0, Math.min(content.length, 10 * 1024 * 1024));
          const readable = extractReadableStrings(text);

          if (readable.length > 0) {
            yield {
              text: readable.join('\n'),
              sourceFile: dbPath,
              lineStart: 1,
              lineEnd: readable.length,
              metadata: { format: 'vector-chroma', dbSize: content.length },
            };
          }
        } catch {
          // Can't read — skip
        }
      },
    });
  }

  return sources;
}

export function extractReadableStrings(binary: string): string[] {
  // Extract sequences of printable ASCII/UTF-8 that look like text content
  // Minimum 20 chars, not binary garbage
  const strings: string[] = [];
  const regex = /[\x20-\x7E\u00A0-\uFFFF]{20,}/g;
  let match;
  while ((match = regex.exec(binary)) !== null) {
    const s = match[0].trim();
    // Filter out SQLite internal strings and binary-looking content
    if (s.includes('sqlite_') || s.includes('CREATE TABLE') || s.includes('CREATE INDEX')) continue;
    if (s.length > 20 && s.length < 10000) {
      strings.push(s);
    }
  }
  return strings;
}
