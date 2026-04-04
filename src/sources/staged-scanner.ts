import { resolve } from 'node:path';
import type { MemorySource, TextChunk } from '../types.js';
import { git, isGitRepo, extractAddedLines } from './git-utils.js';

function buildChunks(
  addedLines: string,
  sourceLabel: string,
): TextChunk[] {
  const lines = addedLines.split('\n').filter(l => l.trim().length > 0);
  if (lines.length === 0) return [];

  const CHUNK = 500;
  const chunks: TextChunk[] = [];
  for (let i = 0; i < lines.length; i += CHUNK) {
    const slice = lines.slice(i, i + CHUNK).join('\n');
    chunks.push({
      text: slice,
      sourceFile: sourceLabel,
      lineStart: i + 1,
      lineEnd: Math.min(i + CHUNK, lines.length),
      metadata: { format: 'git-diff' },
    });
  }
  return chunks;
}

export async function discoverStagedChanges(directory: string): Promise<MemorySource[]> {
  if (!(await isGitRepo(directory))) {
    return [];
  }

  return [{
    type: 'git-commit',
    name: 'git staged changes',
    path: resolve(directory, '.git'),
    async *scan(): AsyncGenerator<TextChunk> {
      // Get list of staged files
      let stagedFiles: string[];
      try {
        const nameOnly = await git(['diff', '--cached', '--name-only'], directory);
        stagedFiles = nameOnly.split('\n').map(f => f.trim()).filter(Boolean);
      } catch {
        return;
      }

      if (stagedFiles.length === 0) return;

      for (const file of stagedFiles) {
        try {
          const diffOutput = await git(
            ['diff', '--cached', '--no-color', '--', file],
            directory,
            10 * 1024 * 1024,
          );
          const addedContent = extractAddedLines(diffOutput).join('\n');
          const chunks = buildChunks(addedContent, `git:staged:${file}`);
          for (const chunk of chunks) {
            yield chunk;
          }
        } catch {
          // Skip files that fail
        }
      }
    },
  }];
}

function validateGitRef(ref: string): string {
  if (ref.startsWith('-')) {
    throw new Error(`Invalid git ref: "${ref}" — must not start with "-"`);
  }
  if (!/^[a-zA-Z0-9_.\/~^@{}\-]+$/.test(ref)) {
    throw new Error(`Invalid git ref: "${ref}" contains disallowed characters`);
  }
  return ref;
}

export async function discoverDiffChanges(directory: string, ref: string): Promise<MemorySource[]> {
  ref = validateGitRef(ref);

  if (!(await isGitRepo(directory))) {
    return [];
  }

  return [{
    type: 'git-commit',
    name: `git diff since ${ref}`,
    path: resolve(directory, '.git'),
    async *scan(): AsyncGenerator<TextChunk> {
      // Get list of changed files relative to ref
      let changedFiles: string[];
      try {
        const nameOnly = await git(['diff', ref, '--name-only'], directory);
        changedFiles = nameOnly.split('\n').map(f => f.trim()).filter(Boolean);
      } catch {
        return;
      }

      if (changedFiles.length === 0) return;

      for (const file of changedFiles) {
        try {
          const diffOutput = await git(
            ['diff', ref, '--no-color', '--', file],
            directory,
            10 * 1024 * 1024,
          );
          const addedContent = extractAddedLines(diffOutput).join('\n');
          const chunks = buildChunks(addedContent, `git:diff:${ref}:${file}`);
          for (const chunk of chunks) {
            yield chunk;
          }
        } catch {
          // Skip files that fail
        }
      }
    },
  }];
}
