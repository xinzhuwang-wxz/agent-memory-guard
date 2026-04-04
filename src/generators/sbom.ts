// ============================================================
// agent-memory-guard — SBOM Generator
// Software Bill of Materials: parse dependency files and generate inventory
// ============================================================

import { readFile } from 'node:fs/promises';
import { glob } from 'glob';

export interface SBOMEntry {
  name: string;
  version: string;
  license?: string;
  type: 'npm' | 'pip' | 'cargo' | 'go' | 'gem';
  source: string; // file path
}

// --- npm (package.json) ---

interface PackageJson {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  license?: string;
}

async function parsePackageJson(filePath: string): Promise<SBOMEntry[]> {
  const raw = await readFile(filePath, 'utf-8');
  const pkg = JSON.parse(raw) as PackageJson;
  const entries: SBOMEntry[] = [];

  const depSections: Array<[Record<string, string> | undefined, string]> = [
    [pkg.dependencies, 'dependencies'],
    [pkg.devDependencies, 'devDependencies'],
    [pkg.peerDependencies, 'peerDependencies'],
    [pkg.optionalDependencies, 'optionalDependencies'],
  ];

  for (const [deps] of depSections) {
    if (!deps) continue;
    for (const [name, version] of Object.entries(deps)) {
      entries.push({
        name,
        version: version.replace(/^[\^~>=<]/, ''),
        type: 'npm',
        source: filePath,
      });
    }
  }

  return entries;
}

// --- pip (requirements.txt) ---

async function parseRequirementsTxt(filePath: string): Promise<SBOMEntry[]> {
  const raw = await readFile(filePath, 'utf-8');
  const entries: SBOMEntry[] = [];

  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    // Skip blank lines, comments, flags
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;

    // Handle extras and environment markers: pkg[extra]==1.0.0; python_version >= "3.8"
    const withoutMarker = line.split(';')[0]!.trim();
    // Strip extras: pkg[extra] -> pkg
    const withoutExtras = withoutMarker.replace(/\[.*?]/, '');

    const match = withoutExtras.match(/^([A-Za-z0-9_\-.]+)\s*(?:[=<>!~]+\s*([^\s,]+))?/);
    if (match) {
      entries.push({
        name: match[1]!,
        version: match[2] ?? 'unknown',
        type: 'pip',
        source: filePath,
      });
    }
  }

  return entries;
}

// --- pip (Pipfile) ---

async function parsePipfile(filePath: string): Promise<SBOMEntry[]> {
  const raw = await readFile(filePath, 'utf-8');
  const entries: SBOMEntry[] = [];
  let inSection = false;

  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    if (line === '[packages]' || line === '[dev-packages]') {
      inSection = true;
      continue;
    }
    if (line.startsWith('[')) {
      inSection = false;
      continue;
    }
    if (!inSection || !line || line.startsWith('#')) continue;

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const name = line.slice(0, eqIdx).trim();
    const rawVersion = line.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
    const version = rawVersion === '*' ? 'latest' : rawVersion.replace(/^[=<>!~]+/, '');

    entries.push({
      name,
      version,
      type: 'pip',
      source: filePath,
    });
  }

  return entries;
}

// --- cargo (Cargo.toml) ---

async function parseCargoToml(filePath: string): Promise<SBOMEntry[]> {
  const raw = await readFile(filePath, 'utf-8');
  const entries: SBOMEntry[] = [];
  let inDeps = false;

  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    if (line === '[dependencies]' || line === '[dev-dependencies]' || line === '[build-dependencies]') {
      inDeps = true;
      continue;
    }
    if (line.startsWith('[')) {
      inDeps = false;
      continue;
    }
    if (!inDeps || !line || line.startsWith('#')) continue;

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const name = line.slice(0, eqIdx).trim();
    const rawValue = line.slice(eqIdx + 1).trim();

    // Version can be a plain string "1.0" or a table { version = "1.0", ... }
    let version = 'unknown';
    const plainMatch = rawValue.match(/^"([^"]+)"/);
    if (plainMatch) {
      version = plainMatch[1]!;
    } else {
      const tableMatch = rawValue.match(/version\s*=\s*"([^"]+)"/);
      if (tableMatch) version = tableMatch[1]!;
    }

    entries.push({ name, version, type: 'cargo', source: filePath });
  }

  return entries;
}

// --- go (go.mod) ---

async function parseGoMod(filePath: string): Promise<SBOMEntry[]> {
  const raw = await readFile(filePath, 'utf-8');
  const entries: SBOMEntry[] = [];
  let inRequire = false;

  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    if (line.startsWith('require (')) {
      inRequire = true;
      continue;
    }
    if (inRequire && line === ')') {
      inRequire = false;
      continue;
    }
    // Single-line require
    const singleMatch = line.match(/^require\s+(\S+)\s+(\S+)/);
    if (singleMatch) {
      entries.push({
        name: singleMatch[1]!,
        version: singleMatch[2]!.replace(/^v/, ''),
        type: 'go',
        source: filePath,
      });
      continue;
    }
    if (inRequire && line && !line.startsWith('//')) {
      const parts = line.split(/\s+/);
      if (parts.length >= 2 && parts[0] && parts[1]) {
        entries.push({
          name: parts[0],
          version: parts[1].replace(/^v/, ''),
          type: 'go',
          source: filePath,
        });
      }
    }
  }

  return entries;
}

// --- gem (Gemfile) ---

async function parseGemfile(filePath: string): Promise<SBOMEntry[]> {
  const raw = await readFile(filePath, 'utf-8');
  const entries: SBOMEntry[] = [];

  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    // gem 'rails', '~> 7.0'  or  gem "rails"
    const match = line.match(/^gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?/);
    if (match) {
      entries.push({
        name: match[1]!,
        version: match[2] ? match[2].replace(/^[~><=]+\s*/, '') : 'latest',
        type: 'gem',
        source: filePath,
      });
    }
  }

  return entries;
}

// --- Main entry point ---

export async function generateSBOM(directory: string): Promise<SBOMEntry[]> {
  const entries: SBOMEntry[] = [];

  const globOpts = { cwd: directory, absolute: true, ignore: ['**/node_modules/**', '**/vendor/**', '**/.git/**'] };

  // npm
  const packageJsonFiles = await glob('**/package.json', globOpts);
  for (const f of packageJsonFiles) {
    try {
      entries.push(...(await parsePackageJson(f)));
    } catch {
      // skip unparseable files
    }
  }

  // pip - requirements.txt
  const requirementsFiles = await glob('**/requirements*.txt', globOpts);
  for (const f of requirementsFiles) {
    try {
      entries.push(...(await parseRequirementsTxt(f)));
    } catch {
      // skip unparseable files
    }
  }

  // pip - Pipfile
  const pipfiles = await glob('**/Pipfile', globOpts);
  for (const f of pipfiles) {
    try {
      entries.push(...(await parsePipfile(f)));
    } catch {
      // skip unparseable files
    }
  }

  // cargo
  const cargoFiles = await glob('**/Cargo.toml', globOpts);
  for (const f of cargoFiles) {
    try {
      entries.push(...(await parseCargoToml(f)));
    } catch {
      // skip unparseable files
    }
  }

  // go
  const goModFiles = await glob('**/go.mod', globOpts);
  for (const f of goModFiles) {
    try {
      entries.push(...(await parseGoMod(f)));
    } catch {
      // skip unparseable files
    }
  }

  // gem
  const gemfiles = await glob('**/Gemfile', globOpts);
  for (const f of gemfiles) {
    try {
      entries.push(...(await parseGemfile(f)));
    } catch {
      // skip unparseable files
    }
  }

  return entries;
}

// Re-export individual parsers for testability
export { parsePackageJson, parseRequirementsTxt, parsePipfile, parseCargoToml, parseGoMod, parseGemfile };

// Convenience: load a single dep file by path
export async function generateSBOMFromFile(filePath: string): Promise<SBOMEntry[]> {
  const lower = filePath.toLowerCase();
  const base = filePath.split('/').pop() ?? '';

  if (base === 'package.json') return parsePackageJson(filePath);
  if (lower.includes('requirements') && lower.endsWith('.txt')) return parseRequirementsTxt(filePath);
  if (base === 'pipfile') return parsePipfile(filePath);
  if (base === 'cargo.toml') return parseCargoToml(filePath);
  if (base === 'go.mod') return parseGoMod(filePath);
  if (base === 'gemfile') return parseGemfile(filePath);

  throw new Error(`Unsupported dependency file: ${filePath}`);
}
