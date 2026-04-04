import { resolve } from 'node:path';
import { homedir, platform } from 'node:os';
import type { MemorySource } from '../types.js';
import { discoverAgentConfigs } from '../sources/agent-config.js';
import { discoverMemoryFiles } from '../sources/memory-file.js';
import { discoverMcpConfigs } from '../sources/mcp-config.js';

/**
 * Multi-OS global agent config paths.
 * These are system-wide agent installations, not project-specific.
 */
function getGlobalAgentDirs(): string[] {
  const home = homedir();
  const os = platform();
  const dirs: string[] = [];

  // Claude Code
  dirs.push(resolve(home, '.claude'));
  if (os === 'darwin') {
    dirs.push(resolve(home, 'Library', 'Application Support', 'Claude'));
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    const localAppData = process.env['LOCALAPPDATA'] ?? resolve(home, 'AppData', 'Local');
    dirs.push(resolve(appData, 'Claude'));
    dirs.push(resolve(localAppData, 'Claude'));
  } else {
    // Linux
    dirs.push(resolve(home, '.config', 'claude'));
  }

  // Cursor
  dirs.push(resolve(home, '.cursor'));
  if (os === 'darwin') {
    dirs.push(resolve(home, 'Library', 'Application Support', 'Cursor'));
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    const userProfile = process.env['USERPROFILE'] ?? home;
    dirs.push(resolve(appData, 'Cursor'));
    dirs.push(resolve(userProfile, '.cursor'));
  } else {
    // Linux
    dirs.push(resolve(home, '.config', 'Cursor'));
  }

  // VS Code / GitHub Copilot
  if (os === 'darwin') {
    dirs.push(resolve(home, 'Library', 'Application Support', 'Code'));
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    dirs.push(resolve(appData, 'Code'));
  } else {
    // Linux
    dirs.push(resolve(home, '.config', 'Code'));
  }

  // Windsurf
  if (os === 'darwin') {
    dirs.push(resolve(home, 'Library', 'Application Support', 'Windsurf'));
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    dirs.push(resolve(appData, 'Windsurf'));
  } else {
    // Linux
    dirs.push(resolve(home, '.config', 'Windsurf'));
  }

  // Continue
  dirs.push(resolve(home, '.continue'));
  if (os === 'win32') {
    const userProfile = process.env['USERPROFILE'] ?? home;
    dirs.push(resolve(userProfile, '.continue'));
  }

  // Aider
  dirs.push(resolve(home, '.aider'));

  return dirs;
}

/**
 * Discover global agent memory sources across all OS-specific paths.
 */
export async function discoverGlobalSources(): Promise<MemorySource[]> {
  const dirs = getGlobalAgentDirs();
  const allSources: MemorySource[] = [];

  const discoveryFns = dirs.flatMap(dir => [
    discoverAgentConfigs(dir).catch(() => [] as MemorySource[]),
    discoverMemoryFiles(dir).catch(() => [] as MemorySource[]),
    discoverMcpConfigs(dir).catch(() => [] as MemorySource[]),
  ]);

  const results = await Promise.all(discoveryFns);
  for (const sources of results) {
    allSources.push(...sources);
  }

  // Deduplicate by path
  const seen = new Set<string>();
  return allSources.filter(s => {
    if (seen.has(s.path)) return false;
    seen.add(s.path);
    return true;
  });
}
