import { readFile } from 'node:fs/promises';
import { resolve, relative } from 'node:path';

export class IgnoreFilter {
  private patterns: string[] = [];

  static async load(directory: string): Promise<IgnoreFilter> {
    const filter = new IgnoreFilter();
    const ignorePath = resolve(directory, '.memoryguardignore');
    try {
      const content = await readFile(ignorePath, 'utf-8');
      filter.patterns = content
        .split('\n')
        .map(line => line.trim())
        .filter(line => line.length > 0 && !line.startsWith('#'));
    } catch {
      // No ignore file — no patterns
    }
    return filter;
  }

  isIgnored(filePath: string, baseDir: string): boolean {
    const rel = relative(baseDir, filePath);
    return this.patterns.some(pattern => {
      // Directory pattern (trailing slash)
      if (pattern.endsWith('/')) {
        return rel.startsWith(pattern) || rel.startsWith(pattern.slice(0, -1) + '/');
      }
      if (pattern.includes('*')) {
        // Convert simple glob to regex
        const regex = new RegExp(
          '^' +
            pattern
              .replace(/\./g, '\\.')
              .replace(/\*\*/g, '.*')
              .replace(/\*/g, '[^/]*') +
            '$',
        );
        return regex.test(rel);
      }
      // Exact match or path segment match
      return rel === pattern || rel.endsWith('/' + pattern) || rel.startsWith(pattern + '/');
    });
  }
}
