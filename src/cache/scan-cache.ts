import { readFile, writeFile, mkdir, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import type { Finding } from '../types.js';

/** Strip rawValue from findings before caching — persist hash instead for dedup purposes */
function stripSecrets(findings: Finding[]): Finding[] {
  return findings.map(f => ({
    ...f,
    rawValue: createHash('sha256').update(f.rawValue).digest('hex').slice(0, 16),
    context: '[cached]',
  }));
}

const CACHE_VERSION = 2;

interface CacheEntry {
  mtime: number;
  size: number;
  contentHash?: string; // only with --strict-cache
  rawFindings: Finding[]; // pre-adjuster findings
  scannedAt: string;
}

interface CacheFile {
  version: number;
  entries: Record<string, CacheEntry>;
}

export class ScanCache {
  private entries: Record<string, CacheEntry> = {};
  private hits = 0;
  private misses = 0;

  static async load(cachePath: string): Promise<ScanCache> {
    const cache = new ScanCache();
    try {
      const raw = await readFile(cachePath, 'utf-8');
      const parsed = JSON.parse(raw) as CacheFile;
      if (parsed.version === CACHE_VERSION) {
        cache.entries = parsed.entries;
      }
    } catch {
      // No cache or invalid — start fresh
    }
    return cache;
  }

  async lookup(filePath: string, strictCache: boolean): Promise<Finding[] | null> {
    const entry = this.entries[filePath];
    if (!entry) { this.misses++; return null; }

    try {
      const stats = await stat(filePath);
      if (stats.mtimeMs !== entry.mtime || stats.size !== entry.size) {
        this.misses++;
        return null;
      }
      if (strictCache && entry.contentHash) {
        const fd = await readFile(filePath);
        const hash = createHash('sha256').update(fd).digest('hex');
        if (hash !== entry.contentHash) { this.misses++; return null; }
      }
      this.hits++;
      return entry.rawFindings;
    } catch {
      this.misses++;
      return null;
    }
  }

  async store(filePath: string, findings: Finding[], strictCache: boolean): Promise<void> {
    try {
      const stats = await stat(filePath);
      const entry: CacheEntry = {
        mtime: stats.mtimeMs,
        size: stats.size,
        scannedAt: new Date().toISOString(),
        rawFindings: findings,
      };
      if (strictCache) {
        const fd = await readFile(filePath);
        entry.contentHash = createHash('sha256').update(fd).digest('hex');
      }
      this.entries[filePath] = { ...entry, rawFindings: stripSecrets(findings) };
    } catch {
      // Can't stat — skip caching
    }
  }

  async save(cachePath: string): Promise<void> {
    const dir = join(cachePath, '..');
    await mkdir(dir, { recursive: true });
    const data: CacheFile = { version: CACHE_VERSION, entries: this.entries };
    await writeFile(cachePath, JSON.stringify(data), 'utf-8');
  }

  get hitRate(): number {
    const total = this.hits + this.misses;
    return total === 0 ? 0 : this.hits / total;
  }
}
