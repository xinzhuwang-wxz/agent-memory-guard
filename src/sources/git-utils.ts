import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export async function git(args: string[], cwd: string, maxBuffer: number = 10 * 1024 * 1024): Promise<string> {
  const { stdout } = await execFileAsync('git', args, { cwd, maxBuffer });
  return stdout;
}

export async function isGitRepo(directory: string): Promise<boolean> {
  try { await git(['rev-parse', '--git-dir'], directory); return true; } catch { return false; }
}

export function extractAddedLines(diff: string): string[] {
  return diff.split('\n')
    .filter(line => line.startsWith('+') && !line.startsWith('+++'))
    .map(line => line.slice(1));
}
