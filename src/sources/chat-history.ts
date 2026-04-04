import { resolve, basename } from 'node:path';
import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists, extractStrings } from './base.js';
import { buildPasteStore, expandPasteReferences } from './history-expander.js';

const CHAT_DIRS = ['logs', 'conversations', 'history', '.claude'];
const CHAT_PATTERNS = ['*session*', '*conversation*', '*chat*', '*dialog*'];

export async function discoverChatHistory(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];
  const seen = new Set<string>();

  // Search in known directories
  for (const dir of CHAT_DIRS) {
    const dirPath = resolve(directory, dir);
    const files = await glob('**/*.{json,jsonl,md}', {
      cwd: dirPath,
      absolute: true,
      nodir: true,
      ignore: ['node_modules/**'],
    }).catch(() => []);

    for (const file of files) {
      if (seen.has(file)) continue;
      seen.add(file);
      sources.push(createChatSource(file));
    }
  }

  // Search for files matching chat patterns in root
  for (const pattern of CHAT_PATTERNS) {
    const files = await glob(`${pattern}.{json,jsonl,md}`, {
      cwd: directory,
      absolute: true,
      nodir: true,
    }).catch(() => []);

    for (const file of files) {
      if (seen.has(file)) continue;
      seen.add(file);
      sources.push(createChatSource(file));
    }
  }

  return sources;
}

function createChatSource(filePath: string): MemorySource {
  return {
    type: 'chat-history',
    name: basename(filePath),
    path: filePath,
    async *scan(): AsyncGenerator<TextChunk> {
      const content = await readFileIfExists(filePath);
      if (!content) return;

      const ext = filePath.split('.').pop();

      if (ext === 'jsonl') {
        // JSONL: one message per line
        const lines = content.split('\n');
        // Build paste store so [Pasted text #N] references can be resolved
        const pasteStore = buildPasteStore(lines);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]!.trim();
          if (!line) continue;
          try {
            const msg = JSON.parse(line);
            const rawText = extractMessageText(msg);
            if (rawText) {
              const text = pasteStore.size > 0
                ? expandPasteReferences(rawText, pasteStore)
                : rawText;
              yield { text, sourceFile: filePath, lineStart: i + 1, lineEnd: i + 1, metadata: { format: 'chat-jsonl' } };
            }
          } catch {
            if (line.length > 0) {
              yield { text: line, sourceFile: filePath, lineStart: i + 1, lineEnd: i + 1, metadata: { format: 'chat-raw' } };
            }
          }
        }
      } else if (ext === 'json') {
        // JSON: try as array of messages first
        try {
          const data = JSON.parse(content);
          if (Array.isArray(data)) {
            for (let i = 0; i < data.length; i++) {
              const text = extractMessageText(data[i]);
              if (text) {
                yield { text, sourceFile: filePath, lineStart: i + 1, lineEnd: i + 1, metadata: { format: 'chat-json', index: i } };
              }
            }
          } else {
            // Single object — extract all strings
            const strings = extractStrings(data);
            if (strings.length > 0) {
              yield { text: strings.join('\n'), sourceFile: filePath, lineStart: 1, lineEnd: content.split('\n').length, metadata: { format: 'json' } };
            }
          }
        } catch {
          yield { text: content, sourceFile: filePath, lineStart: 1, lineEnd: content.split('\n').length, metadata: { format: 'text' } };
        }
      } else {
        // Markdown — yield as text chunks
        const lines = content.split('\n');
        const CHUNK = 200;
        for (let i = 0; i < lines.length; i += CHUNK) {
          const chunk = lines.slice(i, i + CHUNK).join('\n');
          if (chunk.trim()) {
            yield { text: chunk, sourceFile: filePath, lineStart: i + 1, lineEnd: Math.min(i + CHUNK, lines.length), metadata: { format: 'markdown' } };
          }
        }
      }
    },
  };
}

function extractMessageText(msg: unknown): string | null {
  if (typeof msg !== 'object' || msg === null) return null;
  const obj = msg as Record<string, unknown>;
  // Common message formats: {content: "..."}, {text: "..."}, {message: "..."}
  const text = obj.content ?? obj.text ?? obj.message ?? obj.body;
  if (typeof text === 'string' && text.trim().length > 0) return text;
  // Nested content (e.g., {content: [{type: "text", text: "..."}]})
  if (Array.isArray(text)) {
    return text.map(item => {
      if (typeof item === 'string') return item;
      if (typeof item === 'object' && item !== null && 'text' in item) return String((item as Record<string, unknown>).text);
      return '';
    }).filter(Boolean).join('\n');
  }
  return null;
}

