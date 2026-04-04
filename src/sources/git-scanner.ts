import { resolve } from 'node:path';
import type { MemorySource, TextChunk } from '../types.js';
import { git, extractAddedLines } from './git-utils.js';

export async function discoverGitHistory(directory: string, depth: number = 50): Promise<MemorySource[]> {
  // Validate depth
  if (!Number.isFinite(depth) || depth < 1 || depth > 10000) {
    depth = 50;
  }

  // Check if directory is a git repo
  try {
    await git(['rev-parse', '--git-dir'], directory);
  } catch {
    return [];
  }

  return [{
    type: 'git-commit',
    name: `git history (last ${depth} commits)`,
    path: resolve(directory, '.git'),
    async *scan(): AsyncGenerator<TextChunk> {
      // Scan commit messages
      try {
        const log = await git(
          ['log', `-${depth}`, '--pretty=format:%H%n%an%n%ae%n%s%n%b%n---COMMIT_SEP---'],
          directory,
        );

        const commits = log.split('---COMMIT_SEP---').filter(c => c.trim());
        for (let i = 0; i < commits.length; i++) {
          const commit = commits[i]!.trim();
          if (commit) {
            yield {
              text: commit,
              sourceFile: `git:commit:${i + 1}`,
              lineStart: 1,
              lineEnd: commit.split('\n').length,
              metadata: { format: 'git-commit', commitIndex: i },
            };
          }
        }
      } catch {
        // git log failed
      }

      // Scan diffs (added lines only)
      try {
        const diff = await git(
          ['log', `-${depth}`, '--diff-filter=A', '-p', '--no-color', '--', '.', ':(exclude)package-lock.json', ':(exclude)*.lock'],
          directory,
          50 * 1024 * 1024,
        );

        const addedLines = extractAddedLines(diff);

        if (addedLines.length > 0) {
          const CHUNK = 500;
          for (let i = 0; i < addedLines.length; i += CHUNK) {
            const chunk = addedLines.slice(i, i + CHUNK).join('\n');
            yield {
              text: chunk,
              sourceFile: 'git:diff',
              lineStart: i + 1,
              lineEnd: Math.min(i + CHUNK, addedLines.length),
              metadata: { format: 'git-diff' },
            };
          }
        }
      } catch {
        // git diff failed
      }
    },
  }];
}
