import { resolve, basename } from 'node:path';
import { glob } from 'glob';
import type { MemorySource, TextChunk, SourceType } from '../types.js';
import { readFileIfExists, yieldChunks } from './base.js';

const AGENT_CONFIG_FILES = [
  'CLAUDE.md',
  'CLAUDE.local.md',
  '.cursorrules',
  'AGENTS.md',
  '.github/copilot-instructions.md',
  '.windsurfrules',
  'JULES.md',
  '.aider.conf.yml',
  '.continue/config.json',
];

const AGENT_CONFIG_GLOBS = [
  '.cursor/rules/*.mdc',
];

export async function discoverAgentConfigs(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];

  // Check specific files
  for (const file of AGENT_CONFIG_FILES) {
    const fullPath = resolve(directory, file);
    const content = await readFileIfExists(fullPath);
    if (content !== null) {
      sources.push(createFileSource(fullPath, file, 'agent-config'));
    }
  }

  // Check glob patterns
  for (const pattern of AGENT_CONFIG_GLOBS) {
    const matches = await glob(pattern, { cwd: directory, absolute: true });
    for (const match of matches) {
      sources.push(createFileSource(match, basename(match), 'agent-config'));
    }
  }

  return sources;
}

function createFileSource(fullPath: string, name: string, type: SourceType): MemorySource {
  return {
    type,
    name,
    path: fullPath,
    async *scan(): AsyncGenerator<TextChunk> {
      const content = await readFileIfExists(fullPath);
      if (content) {
        yield* yieldChunks(content, fullPath);
      }
    },
  };
}

export { createFileSource };
