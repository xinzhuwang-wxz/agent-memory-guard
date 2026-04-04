import { basename } from 'node:path';
import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists } from './base.js';

export async function discoverDockerFiles(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];

  // Find Dockerfiles and docker-compose files
  const patterns = [
    '**/Dockerfile',
    '**/*.dockerfile',
    '**/docker-compose*.yml',
    '**/docker-compose*.yaml',
    '**/.env',
    '**/.env.*',
  ];
  const ignore = ['node_modules/**', '.git/**', 'dist/**', '_ref/**'];

  const files = await glob(patterns, { cwd: directory, absolute: true, ignore, nodir: true });

  for (const file of files) {
    sources.push({
      type: 'memory-file', // Docker configs are scanned as general memory files
      name: basename(file),
      path: file,
      async *scan(): AsyncGenerator<TextChunk> {
        const content = await readFileIfExists(file);
        if (!content) return;

        // For Dockerfiles, only yield ENV/ARG/RUN lines (most likely to contain secrets)
        if (basename(file).toLowerCase().includes('dockerfile')) {
          const lines = content.split('\n');
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i]!.trim();
            if (/^(ENV|ARG|RUN|COPY.*\.env|ADD.*\.env)/i.test(line)) {
              yield {
                text: line,
                sourceFile: file,
                lineStart: i + 1,
                lineEnd: i + 1,
                metadata: { format: 'dockerfile' },
              };
            }
          }
        } else {
          // For docker-compose and .env files, yield full content
          yield {
            text: content,
            sourceFile: file,
            lineStart: 1,
            lineEnd: content.split('\n').length,
            metadata: {
              format: basename(file).includes('.env') ? 'dotenv' : 'docker-compose',
            },
          };
        }
      },
    });
  }

  return sources;
}
