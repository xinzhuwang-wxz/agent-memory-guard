import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists, extractStrings } from './base.js';

const SKIP_DIRS = ['node_modules', '.git', 'dist', '_ref', 'coverage', '.omc', 'examples', '.amg'];

export async function discoverGenericFiles(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];

  const ignore = SKIP_DIRS.map(d => `${d}/**`);
  const matches = await glob('**/*.{json,jsonl,md}', { cwd: directory, absolute: true, ignore, nodir: true });

  for (const match of matches) {
    // Skip package-lock, tsconfig, etc.
    const base = match.split('/').pop() ?? '';
    if (['package-lock.json', 'package.json', 'tsconfig.json'].includes(base)) continue;

    const ext = base.split('.').pop() ?? '';
    sources.push({
      type: 'memory-file',
      name: base,
      path: match,
      scan: () => scanFile(match, ext),
    });
  }

  return sources;
}

async function* scanFile(filePath: string, ext: string): AsyncGenerator<TextChunk> {
  const content = await readFileIfExists(filePath);
  if (!content) return;

  if (ext === 'jsonl') {
    yield* scanJsonl(content, filePath);
  } else if (ext === 'json') {
    yield* scanJson(content, filePath);
  } else {
    // Markdown or other text — yield as line-based chunks
    yield* scanText(content, filePath);
  }
}

async function* scanJsonl(content: string, filePath: string): AsyncGenerator<TextChunk> {
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (!line) continue;
    try {
      const obj = JSON.parse(line);
      const strings = extractStrings(obj);
      if (strings.length > 0) {
        yield {
          text: strings.join('\n'),
          sourceFile: filePath,
          lineStart: i + 1,
          lineEnd: i + 1,
          metadata: { format: 'jsonl', lineIndex: i },
        };
      }
    } catch {
      // Not valid JSON, yield as plain text
      if (line.length > 0) {
        yield {
          text: line,
          sourceFile: filePath,
          lineStart: i + 1,
          lineEnd: i + 1,
          metadata: { format: 'jsonl-raw' },
        };
      }
    }
  }
}

async function* scanJson(content: string, filePath: string): AsyncGenerator<TextChunk> {
  try {
    const obj = JSON.parse(content);
    const strings = extractStrings(obj);
    if (strings.length > 0) {
      yield {
        text: strings.join('\n'),
        sourceFile: filePath,
        lineStart: 1,
        lineEnd: content.split('\n').length,
        metadata: { format: 'json' },
      };
    }
  } catch {
    // Not valid JSON, yield as plain text
    yield* scanText(content, filePath);
  }
}

async function* scanText(content: string, filePath: string): AsyncGenerator<TextChunk> {
  const lines = content.split('\n');
  const CHUNK_SIZE = 500;
  for (let i = 0; i < lines.length; i += CHUNK_SIZE) {
    const chunk = lines.slice(i, i + CHUNK_SIZE).join('\n');
    if (chunk.trim().length > 0) {
      yield {
        text: chunk,
        sourceFile: filePath,
        lineStart: i + 1,
        lineEnd: Math.min(i + CHUNK_SIZE, lines.length),
        metadata: { format: 'text' },
      };
    }
  }
}

