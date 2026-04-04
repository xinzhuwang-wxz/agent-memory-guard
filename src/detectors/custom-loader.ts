import { readdir, readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import type { DetectionPattern, Severity } from '../types.js';

interface CustomPatternDef {
  id: string;
  type: string;
  label: string;
  regex: string; // string, will be compiled to RegExp
  severity: Severity;
  confidence: number;
  contextWords?: string[];
  recommendation: string;
}

const MAX_REGEX_LENGTH = 1024;

// Detect catastrophic backtracking patterns: nested quantifiers like (a+)+, (a*)*
const REDOS_PATTERNS = [
  /\([^)]*[+*{][^)]*\)[+*{]/, // nested quantifiers: (x+)+, (x*)+, (x{2,})+
  /\(\?:[^)]*[+*][^)]*\)[+*]/, // non-capturing nested quantifiers: (?:x+)+
  /\.\*.*\.\*/,                  // multiple .* (greedy overlaps)
  /(\\\w\+\s*){2,}\+/,          // repeated char class: (\w+\s+)+
  /\[[^\]]*\]\{[\d,]+\}.*\[[^\]]*\]\{[\d,]+\}/, // overlapping quantified char classes
];

function isReDoSSafe(pattern: string): boolean {
  if (pattern.length > MAX_REGEX_LENGTH) return false;
  for (const dangerous of REDOS_PATTERNS) {
    if (dangerous.test(pattern)) return false;
  }
  // Try to compile — reject if invalid
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parse a simple YAML subset for flat key-value and array structures.
 * Supports the pattern definition format used by agent-memory-guard.
 * Each item is delimited by `- id:` at the start of a line.
 */
export function parseYamlPatterns(content: string): CustomPatternDef[] {
  const results: CustomPatternDef[] = [];

  // Split into items on lines starting with "- id:"
  const rawItems = content.split(/^(?=- id:)/m);

  for (const rawItem of rawItems) {
    const trimmed = rawItem.trim();
    if (!trimmed || !trimmed.startsWith('- id:')) continue;

    // Strip the leading "- " from the first line so we can parse key-value
    const normalized = trimmed.replace(/^-\s+/, '');

    const lines = normalized.split('\n');

    const kv: Record<string, string | string[]> = {};
    let currentKey: string | null = null;
    const contextWords: string[] = [];
    let inContextWords = false;

    for (const line of lines) {
      // Indented array items: "  - value"
      if (/^\s{2,}-\s+/.test(line)) {
        const value = line.replace(/^\s+-\s+/, '').trim();
        if (inContextWords) {
          contextWords.push(value);
        }
        continue;
      }

      // Key-value pair: "key: value" or "key:" (start of block) — allow optional leading whitespace
      const kvMatch = line.match(/^\s*(\w+):\s*(.*)/);
      if (kvMatch) {
        currentKey = kvMatch[1]!;
        const value = kvMatch[2]!.trim();

        if (currentKey === 'contextWords') {
          inContextWords = true;
          // value might be empty (block form) or inline list — only block form supported
        } else {
          inContextWords = false;
          // Strip surrounding quotes if present
          kv[currentKey] = value.replace(/^["']|["']$/g, '');
        }
        continue;
      }

      // Reset context words tracking if we hit an unrelated line
      if (!/^\s/.test(line) && line.trim() !== '') {
        inContextWords = false;
        currentKey = null;
      }
    }

    if (contextWords.length > 0) {
      kv['contextWords'] = contextWords;
    }

    const id = kv['id'];
    const type = kv['type'];
    const label = kv['label'];
    const regex = kv['regex'];
    const severity = kv['severity'];
    const confidence = kv['confidence'];
    const recommendation = kv['recommendation'];

    if (
      typeof id !== 'string' || !id ||
      typeof type !== 'string' || !type ||
      typeof label !== 'string' || !label ||
      typeof regex !== 'string' || !regex ||
      typeof severity !== 'string' || !severity ||
      typeof confidence !== 'string' || !confidence ||
      typeof recommendation !== 'string' || !recommendation
    ) {
      continue;
    }

    const parsed: CustomPatternDef = {
      id,
      type,
      label,
      regex,
      severity: severity as Severity,
      confidence: parseFloat(confidence),
      recommendation,
    };

    if (Array.isArray(kv['contextWords']) && kv['contextWords'].length > 0) {
      parsed.contextWords = kv['contextWords'] as string[];
    }

    results.push(parsed);
  }

  return results;
}

export class CustomPatternLoader {
  static async load(directory: string): Promise<DetectionPattern[]> {
    const patternsDir = resolve(directory, '.amg', 'patterns');
    const patterns: DetectionPattern[] = [];

    try {
      const files = await readdir(patternsDir);
      for (const file of files) {
        const ext = extname(file);
        if (ext !== '.json' && ext !== '.yaml' && ext !== '.yml') continue;

        const content = await readFile(resolve(patternsDir, file), 'utf-8');

        let defs: CustomPatternDef[];
        if (ext === '.json') {
          defs = JSON.parse(content) as CustomPatternDef[];
        } else {
          // YAML (.yaml / .yml)
          defs = parseYamlPatterns(content);
        }

        for (const def of defs) {
          if (!isReDoSSafe(def.regex)) {
            process.stderr.write(`Warning: Skipping unsafe pattern "${def.id}" (ReDoS risk or too long)\n`);
            continue;
          }
          patterns.push({
            ...def,
            regex: new RegExp(def.regex, 'g'),
          });
        }
      }
    } catch {
      // No custom patterns directory — that's fine
    }

    return patterns;
  }
}

export { isReDoSSafe };
