import { resolve, basename } from 'node:path';
import { homedir } from 'node:os';
import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists, yieldChunks } from './base.js';

export interface MemoryMetadata {
  name?: string;
  type?: 'user' | 'feedback' | 'project' | 'reference';
  description?: string;
}

export function parseFrontmatter(content: string): { metadata: MemoryMetadata; body: string } {
  const match = content.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (!match) return { metadata: {}, body: content };

  const frontmatter = match[1]!;
  const body = match[2]!;

  // Simple YAML key-value parsing (no dependency needed)
  const metadata: MemoryMetadata = {};
  for (const line of frontmatter.split('\n')) {
    const [key, ...rest] = line.split(':');
    if (key && rest.length > 0) {
      const value = rest.join(':').trim();
      if (key.trim() === 'name') metadata.name = value;
      if (key.trim() === 'type') metadata.type = value as MemoryMetadata['type'];
      if (key.trim() === 'description') metadata.description = value;
    }
  }

  return { metadata, body };
}

export async function discoverMemoryFiles(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];

  // Project-local .claude/memory/
  const localMemoryDir = resolve(directory, '.claude', 'memory');
  const localFiles = await glob('**/*', { cwd: localMemoryDir, absolute: true, nodir: true }).catch(() => []);

  for (const file of localFiles) {
    sources.push({
      type: 'memory-file',
      name: basename(file),
      path: file,
      async *scan(): AsyncGenerator<TextChunk> {
        const content = await readFileIfExists(file);
        if (!content) return;
        const { metadata: frontmatter, body } = parseFrontmatter(content);
        for await (const chunk of yieldChunks(body, file)) {
          yield { ...chunk, metadata: { ...chunk.metadata, ...frontmatter } };
        }
      },
    });
  }

  // Global ~/.claude/ memory (CLAUDE.md, settings, etc.)
  const home = homedir();
  const globalClaudeDir = resolve(home, '.claude');
  const globalMemoryFiles = [
    resolve(globalClaudeDir, 'CLAUDE.md'),
    resolve(globalClaudeDir, 'settings.json'),
  ];

  for (const file of globalMemoryFiles) {
    const content = await readFileIfExists(file);
    if (content !== null) {
      sources.push({
        type: 'memory-file',
        name: `~/.claude/${basename(file)}`,
        path: file,
        async *scan(): AsyncGenerator<TextChunk> {
          const c = await readFileIfExists(file);
          if (!c) return;
          const { metadata: frontmatter, body } = parseFrontmatter(c);
          for await (const chunk of yieldChunks(body, file)) {
            yield { ...chunk, metadata: { ...chunk.metadata, ...frontmatter } };
          }
        },
      });
    }
  }

  return sources;
}
