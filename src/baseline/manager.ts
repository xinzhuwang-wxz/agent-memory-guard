import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import type { Finding } from '../types.js';

export interface BaselineEntry {
  findingHash: string;
  type: string;
  source: string;
  firstSeen: string;
  status: 'active' | 'resolved';
}

export interface Baseline {
  version: number;
  createdAt: string;
  updatedAt: string;
  entries: BaselineEntry[];
}

export function hashFinding(f: Finding): string {
  const raw = `${f.type}:${f.source}:${f.line}:${f.rawValue}`;
  return createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

export class BaselineManager {
  static baselinePath(directory: string): string {
    return join(directory, '.amg', 'baseline.json');
  }

  static async load(directory: string): Promise<Baseline | null> {
    const path = BaselineManager.baselinePath(directory);
    try {
      const raw = await readFile(path, 'utf8');
      const parsed: unknown = JSON.parse(raw);
      // Schema validation
      if (typeof parsed !== 'object' || parsed === null) return null;
      const obj = parsed as Record<string, unknown>;
      if (typeof obj['version'] !== 'number') return null;
      if (!Array.isArray(obj['entries'])) return null;
      for (const entry of obj['entries'] as unknown[]) {
        if (typeof entry !== 'object' || entry === null) return null;
        const e = entry as Record<string, unknown>;
        if (typeof e['findingHash'] !== 'string' || typeof e['type'] !== 'string') return null;
      }
      return parsed as Baseline;
    } catch {
      return null;
    }
  }

  static async save(directory: string, findings: Finding[]): Promise<void> {
    const path = BaselineManager.baselinePath(directory);
    const dir = join(directory, '.amg');
    await mkdir(dir, { recursive: true });

    const now = new Date().toISOString();

    // Load existing baseline to preserve firstSeen dates
    const existing = await BaselineManager.load(directory);
    const existingMap = new Map<string, BaselineEntry>(
      existing ? existing.entries.map(e => [e.findingHash, e]) : [],
    );

    const entries: BaselineEntry[] = findings.map(f => {
      const hash = hashFinding(f);
      const prev = existingMap.get(hash);
      return {
        findingHash: hash,
        type: f.type,
        source: f.source,
        firstSeen: prev?.firstSeen ?? now,
        status: 'active' as const,
      };
    });

    const baseline: Baseline = {
      version: 1,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      entries,
    };

    await writeFile(path, JSON.stringify(baseline, null, 2), 'utf8');
  }

  static compare(
    baseline: Baseline,
    currentFindings: Finding[],
  ): {
    newFindings: Finding[];
    resolvedFindings: BaselineEntry[];
    unchangedFindings: Finding[];
  } {
    const baselineHashes = new Set(
      baseline.entries.filter(e => e.status === 'active').map(e => e.findingHash),
    );
    const currentHashes = new Set(currentFindings.map(f => hashFinding(f)));

    const newFindings = currentFindings.filter(f => !baselineHashes.has(hashFinding(f)));
    const unchangedFindings = currentFindings.filter(f => baselineHashes.has(hashFinding(f)));
    const resolvedFindings = baseline.entries.filter(
      e => e.status === 'active' && !currentHashes.has(e.findingHash),
    );

    return { newFindings, resolvedFindings, unchangedFindings };
  }
}
