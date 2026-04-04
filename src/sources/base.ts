import { readFile, stat } from 'node:fs/promises';
import type { TextChunk } from '../types.js';

const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10MB

export async function readFileIfExists(filePath: string): Promise<string | null> {
  try {
    const stats = await stat(filePath);
    if (stats.size > MAX_FILE_SIZE) {
      console.warn(`Skipping ${filePath}: file exceeds 10MB limit`);
      return null;
    }
    return await readFile(filePath, 'utf-8');
  } catch {
    return null;
  }
}

/** Split text into chunks by line groups for efficient scanning */
export function textToChunks(text: string, sourceFile: string, chunkSize: number = 500): TextChunk[] {
  const lines = text.split('\n');
  const chunks: TextChunk[] = [];

  for (let i = 0; i < lines.length; i += chunkSize) {
    const chunkLines = lines.slice(i, i + chunkSize);
    chunks.push({
      text: chunkLines.join('\n'),
      sourceFile,
      lineStart: i + 1,
      lineEnd: Math.min(i + chunkSize, lines.length),
      metadata: {},
    });
  }

  return chunks;
}

/** Yield chunks as an async generator from text */
export async function* yieldChunks(text: string, sourceFile: string): AsyncGenerator<TextChunk> {
  const chunks = textToChunks(text, sourceFile);
  for (const chunk of chunks) {
    yield chunk;
  }
}

/** Recursively extract all string values from a JSON object */
export function extractStrings(obj: unknown, maxDepth: number = 10): string[] {
  if (maxDepth <= 0) return [];
  if (typeof obj === 'string') return obj.trim() ? [obj] : [];
  if (Array.isArray(obj)) return obj.flatMap(i => extractStrings(i, maxDepth - 1));
  if (typeof obj === 'object' && obj !== null) return Object.values(obj).flatMap(v => extractStrings(v, maxDepth - 1));
  return [];
}
