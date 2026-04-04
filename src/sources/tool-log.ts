import { resolve, basename } from 'node:path';
import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists } from './base.js';

const TOOL_LOG_DIRS = ['logs', '.claude', 'tool-logs', 'tool-calls'];
const TOOL_LOG_PATTERNS = ['*tool-log*', '*tool-call*', '*tool_log*', '*tool_call*'];

export async function discoverToolLogs(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];
  const seen = new Set<string>();

  for (const dir of TOOL_LOG_DIRS) {
    const dirPath = resolve(directory, dir);
    const files = await glob('**/*.jsonl', {
      cwd: dirPath, absolute: true, nodir: true,
      ignore: ['node_modules/**'],
    }).catch(() => []);

    for (const file of files) {
      if (seen.has(file)) continue;
      seen.add(file);
      sources.push(createToolLogSource(file));
    }
  }

  for (const pattern of TOOL_LOG_PATTERNS) {
    const files = await glob(`${pattern}.jsonl`, {
      cwd: directory, absolute: true, nodir: true,
    }).catch(() => []);

    for (const file of files) {
      if (seen.has(file)) continue;
      seen.add(file);
      sources.push(createToolLogSource(file));
    }
  }

  return sources;
}

function createToolLogSource(filePath: string): MemorySource {
  return {
    type: 'tool-log',
    name: basename(filePath),
    path: filePath,
    async *scan(): AsyncGenerator<TextChunk> {
      const content = await readFileIfExists(filePath);
      if (!content) return;

      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!.trim();
        if (!line) continue;
        try {
          const entry = JSON.parse(line) as Record<string, unknown>;
          // Scan both input and output fields
          const parts: string[] = [];
          if (entry.input) parts.push(typeof entry.input === 'string' ? entry.input : JSON.stringify(entry.input));
          if (entry.output) parts.push(typeof entry.output === 'string' ? entry.output : JSON.stringify(entry.output));
          if (entry.result) parts.push(typeof entry.result === 'string' ? entry.result : JSON.stringify(entry.result));

          if (parts.length > 0) {
            yield {
              text: parts.join('\n'),
              sourceFile: filePath,
              lineStart: i + 1,
              lineEnd: i + 1,
              metadata: { format: 'tool-log', tool: entry.tool ?? 'unknown' },
            };
          }
        } catch {
          if (line.length > 5) {
            yield { text: line, sourceFile: filePath, lineStart: i + 1, lineEnd: i + 1, metadata: { format: 'tool-log-raw' } };
          }
        }
      }
    },
  };
}
