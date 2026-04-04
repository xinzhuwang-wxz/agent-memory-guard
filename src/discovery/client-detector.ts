import { resolve } from 'node:path';
import { homedir, platform } from 'node:os';
import { access, readFile } from 'node:fs/promises';

export interface DetectedClient {
  name: string;
  version?: string;
  configPath: string;
  platform: string;
}

/** Try to read a version string from a package.json at a given path */
async function readPackageVersion(pkgPath: string): Promise<string | undefined> {
  try {
    const content = await readFile(pkgPath, 'utf-8');
    const obj = JSON.parse(content) as { version?: string };
    return typeof obj.version === 'string' ? obj.version : undefined;
  } catch {
    return undefined;
  }
}

/** Check whether a filesystem path exists */
async function pathExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/** Try running a binary with --version and return the trimmed output */
async function binaryVersion(bin: string): Promise<string | undefined> {
  try {
    const { execFile } = await import('node:child_process');
    const { promisify } = await import('node:util');
    const execFileAsync = promisify(execFile);
    const { stdout } = await execFileAsync(bin, ['--version'], { timeout: 3000 });
    return stdout.trim().split('\n')[0]?.trim() || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Detect installed AI agent clients by checking binary availability and
 * config file existence.
 */
export async function detectClients(): Promise<DetectedClient[]> {
  const home = homedir();
  const os = platform();
  const clients: DetectedClient[] = [];

  // ── Claude Code ──────────────────────────────────────────────────────────────
  const claudeConfigPath = resolve(home, '.claude');
  if (await pathExists(claudeConfigPath)) {
    const version = await binaryVersion('claude');
    clients.push({
      name: 'Claude Code',
      version,
      configPath: claudeConfigPath,
      platform: os,
    });
  }

  // ── Claude Desktop ───────────────────────────────────────────────────────────
  let claudeDesktopConfig: string | null = null;
  if (os === 'darwin') {
    claudeDesktopConfig = resolve(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    claudeDesktopConfig = resolve(appData, 'Claude', 'claude_desktop_config.json');
  } else {
    claudeDesktopConfig = resolve(home, '.config', 'claude', 'claude_desktop_config.json');
  }
  if (claudeDesktopConfig && await pathExists(claudeDesktopConfig)) {
    clients.push({
      name: 'Claude Desktop',
      configPath: claudeDesktopConfig,
      platform: os,
    });
  }

  // ── Cursor ──────────────────────────────────────────────────────────────────
  const cursorConfigPath = resolve(home, '.cursor');
  if (await pathExists(cursorConfigPath)) {
    const version = await binaryVersion('cursor');
    clients.push({
      name: 'Cursor',
      version,
      configPath: cursorConfigPath,
      platform: os,
    });
  }

  // ── VS Code + Copilot ────────────────────────────────────────────────────────
  let vscodeConfigPath: string | null = null;
  if (os === 'darwin') {
    vscodeConfigPath = resolve(home, 'Library', 'Application Support', 'Code', 'User', 'settings.json');
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    vscodeConfigPath = resolve(appData, 'Code', 'User', 'settings.json');
  } else {
    vscodeConfigPath = resolve(home, '.config', 'Code', 'User', 'settings.json');
  }
  if (vscodeConfigPath && await pathExists(vscodeConfigPath)) {
    const version = await binaryVersion('code');
    clients.push({
      name: 'VS Code',
      version,
      configPath: vscodeConfigPath,
      platform: os,
    });
  }

  // ── Windsurf ─────────────────────────────────────────────────────────────────
  let windsurfConfigPath: string | null = null;
  if (os === 'darwin') {
    windsurfConfigPath = resolve(home, 'Library', 'Application Support', 'Windsurf', 'User', 'settings.json');
  } else if (os === 'win32') {
    const appData = process.env['APPDATA'] ?? resolve(home, 'AppData', 'Roaming');
    windsurfConfigPath = resolve(appData, 'Windsurf', 'User', 'settings.json');
  } else {
    windsurfConfigPath = resolve(home, '.config', 'Windsurf', 'User', 'settings.json');
  }
  if (windsurfConfigPath && await pathExists(windsurfConfigPath)) {
    const version = await binaryVersion('windsurf');
    clients.push({
      name: 'Windsurf',
      version,
      configPath: windsurfConfigPath,
      platform: os,
    });
  }

  // ── Gemini CLI ───────────────────────────────────────────────────────────────
  const geminiConfigPath = resolve(home, '.gemini');
  if (await pathExists(geminiConfigPath)) {
    const version = await binaryVersion('gemini');
    clients.push({
      name: 'Gemini CLI',
      version,
      configPath: geminiConfigPath,
      platform: os,
    });
  }

  // ── Amazon Q ────────────────────────────────────────────────────────────────
  const amazonQConfigPath = resolve(home, '.aws', 'amazonq');
  if (await pathExists(amazonQConfigPath)) {
    const version = await binaryVersion('q');
    clients.push({
      name: 'Amazon Q',
      version,
      configPath: amazonQConfigPath,
      platform: os,
    });
  }

  // ── Kiro ─────────────────────────────────────────────────────────────────────
  const kiroConfigPath = resolve(home, '.kiro');
  if (await pathExists(kiroConfigPath)) {
    const version = await binaryVersion('kiro');
    clients.push({
      name: 'Kiro',
      version,
      configPath: kiroConfigPath,
      platform: os,
    });
  }

  // ── Codex CLI ────────────────────────────────────────────────────────────────
  const codexConfigPath = resolve(home, '.codex');
  if (await pathExists(codexConfigPath)) {
    const version = await binaryVersion('codex');
    clients.push({
      name: 'Codex CLI',
      version,
      configPath: codexConfigPath,
      platform: os,
    });
  }

  // ── Aider ────────────────────────────────────────────────────────────────────
  const aiderConfigPath = resolve(home, '.aider');
  if (await pathExists(aiderConfigPath)) {
    const version = await binaryVersion('aider');
    clients.push({
      name: 'Aider',
      version,
      configPath: aiderConfigPath,
      platform: os,
    });
  }

  // ── Continue ─────────────────────────────────────────────────────────────────
  const continueConfigPath = resolve(home, '.continue');
  if (await pathExists(continueConfigPath)) {
    // Try reading version from package.json in the extension dir
    const continuePkg = resolve(continueConfigPath, 'package.json');
    const version = await readPackageVersion(continuePkg);
    clients.push({
      name: 'Continue',
      version,
      configPath: continueConfigPath,
      platform: os,
    });
  }

  return clients;
}
