import { resolve, basename, dirname } from 'node:path';
import { glob } from 'glob';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists, yieldChunks } from './base.js';

export interface SkillManifest {
  name: string;
  description: string;
  tools?: string[];
  allowedDomains?: string[];
  permissions?: string[];
}

/** Dangerous tool names that warrant a security flag */
const DANGEROUS_TOOLS = new Set([
  'Bash', 'bash', 'shell', 'exec', 'execute',
  'computer', 'computer_use',
  'file_write', 'write_file', 'WriteFile',
  'WebFetch', 'web_fetch', 'fetch',
  'network', 'http_request',
]);

/** Broad permissions that warrant a security flag */
const BROAD_PERMISSIONS = new Set([
  '*', 'all', 'admin', 'root', 'sudo',
  'full_access', 'unrestricted',
]);

/**
 * Parse YAML-style frontmatter from a markdown file.
 * Handles simple key: value and key: [array, values] patterns.
 */
export function parseSkillFrontmatter(content: string): { manifest: Partial<SkillManifest>; body: string } {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match) return { manifest: {}, body: content };

  const frontmatterText = match[1]!;
  const body = match[2]!;
  const manifest: Partial<SkillManifest> = {};

  const lines = frontmatterText.split('\n');
  // currentKey tracks array context; written but read implicitly through currentArray
  let currentKey: string | null = null; // eslint-disable-line @typescript-eslint/no-unused-vars
  void currentKey; // suppress TS6133
  let currentArray: string[] | null = null;

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();

    // Array item continuation: "  - value"
    if (currentArray !== null && /^\s+-\s+/.test(line)) {
      const value = line.replace(/^\s+-\s+/, '').trim();
      currentArray.push(value);
      continue;
    }

    // End of array block if we hit a non-indented non-array line
    if (currentArray !== null && !/^\s+-\s+/.test(line) && line.trim() !== '') {
      currentArray = null;
      currentKey = null;
    }

    const kvMatch = line.match(/^(\w[\w-]*):\s*(.*)/);
    if (!kvMatch) continue;

    const key = kvMatch[1]!.toLowerCase();
    const value = kvMatch[2]!.trim();

    // Inline array: key: [a, b, c]
    if (value.startsWith('[') && value.endsWith(']')) {
      const items = value
        .slice(1, -1)
        .split(',')
        .map(s => s.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean);
      setManifestArray(manifest, key, items);
      currentKey = null;
      currentArray = null;
      continue;
    }

    // Start of block array: key:
    if (value === '') {
      currentKey = key;
      const arr: string[] = [];
      currentArray = arr;
      setManifestArray(manifest, key, arr);
      continue;
    }

    // Simple scalar
    if (key === 'name') manifest.name = value.replace(/^['"]|['"]$/g, '');
    else if (key === 'description') manifest.description = value.replace(/^['"]|['"]$/g, '');
    currentKey = null;
    currentArray = null;
  }

  return { manifest, body };
}

function setManifestArray(manifest: Partial<SkillManifest>, key: string, arr: string[]): void {
  if (key === 'tools') manifest.tools = arr;
  else if (key === 'allowed_domains' || key === 'alloweddomains') manifest.allowedDomains = arr;
  else if (key === 'permissions') manifest.permissions = arr;
}

/** Check whether a parsed skill manifest has broad or dangerous permissions */
export function hasBroadPermissions(manifest: Partial<SkillManifest>): boolean {
  if (manifest.permissions?.some(p => BROAD_PERMISSIONS.has(p))) return true;
  if (manifest.allowedDomains?.some(d => d === '*' || d === 'all')) return true;
  return false;
}

/** Check whether a skill requests dangerous tools */
export function hasDangerousTools(manifest: Partial<SkillManifest>): boolean {
  return manifest.tools?.some(t => DANGEROUS_TOOLS.has(t)) ?? false;
}

/**
 * Discover SKILL.md manifests and .claude/commands/*.md files in a directory.
 */
export async function discoverSkills(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];
  const seen = new Set<string>();

  // .claude/commands/*.md — Claude Code slash commands
  const commandsDir = resolve(directory, '.claude', 'commands');
  const commandFiles = await glob('**/*.md', {
    cwd: commandsDir,
    absolute: true,
    nodir: true,
  }).catch(() => [] as string[]);

  for (const file of commandFiles) {
    if (seen.has(file)) continue;
    seen.add(file);
    sources.push(createSkillSource(file, 'command'));
  }

  // SKILL.md files anywhere in the project
  const skillFiles = await glob('**/SKILL.md', {
    cwd: directory,
    absolute: true,
    nodir: true,
    ignore: ['node_modules/**', '.git/**'],
  }).catch(() => [] as string[]);

  for (const file of skillFiles) {
    if (seen.has(file)) continue;
    seen.add(file);
    sources.push(createSkillSource(file, 'skill'));
  }

  // Also check for scheduled-tasks SKILL.md under .claude/
  const claudeSkillFiles = await glob('.claude/**/*.md', {
    cwd: directory,
    absolute: true,
    nodir: true,
    ignore: ['.claude/commands/**'],
  }).catch(() => [] as string[]);

  for (const file of claudeSkillFiles) {
    if (seen.has(file)) continue;
    seen.add(file);
    sources.push(createSkillSource(file, 'skill'));
  }

  return sources;
}

function createSkillSource(filePath: string, kind: 'skill' | 'command'): MemorySource {
  const name = `${kind}:${basename(dirname(filePath))}/${basename(filePath)}`;
  return {
    type: 'memory-file',
    name,
    path: filePath,
    async *scan(): AsyncGenerator<TextChunk> {
      const content = await readFileIfExists(filePath);
      if (!content) return;

      const { manifest, body } = parseSkillFrontmatter(content);

      // Build extra metadata flags for downstream detectors
      const extra: Record<string, unknown> = {
        skillKind: kind,
        skillName: manifest.name ?? basename(filePath, '.md'),
        hasBroadPermissions: hasBroadPermissions(manifest),
        hasDangerousTools: hasDangerousTools(manifest),
        tools: manifest.tools ?? [],
        permissions: manifest.permissions ?? [],
        allowedDomains: manifest.allowedDomains ?? [],
      };

      // Yield the full content (frontmatter + body) so all detectors can see it
      for await (const chunk of yieldChunks(content, filePath)) {
        yield { ...chunk, metadata: { ...chunk.metadata, ...extra } };
      }

      // If body is different from full content, also yield body for clean scanning
      if (body && body !== content) {
        for await (const chunk of yieldChunks(body, filePath)) {
          yield { ...chunk, metadata: { ...chunk.metadata, ...extra } };
        }
      }
    },
  };
}
