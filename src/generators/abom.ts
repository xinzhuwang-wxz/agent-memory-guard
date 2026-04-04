// ============================================================
// agent-memory-guard — ABOM Generator
// Agent Bill of Materials: inventory of agent tools, resources, models
// ============================================================

import { readFile } from 'node:fs/promises';
import { glob } from 'glob';

export interface ABOMEntry {
  agentName: string;
  configPath: string;
  mcpServers: string[];
  tools: string[];
  models?: string[];
  permissions: string[];
}

// --- Claude settings.json (.claude/settings.json) ---

interface ClaudeSettings {
  mcpServers?: Record<string, unknown>;
  permissions?: {
    allow?: string[];
    deny?: string[];
  };
  tools?: string[];
  models?: string[];
}

function extractMcpServers(settings: ClaudeSettings): string[] {
  if (!settings.mcpServers) return [];
  return Object.keys(settings.mcpServers);
}

function extractPermissions(settings: ClaudeSettings): string[] {
  const perms: string[] = [];
  if (settings.permissions?.allow) {
    for (const p of settings.permissions.allow) {
      perms.push(`allow:${p}`);
    }
  }
  if (settings.permissions?.deny) {
    for (const p of settings.permissions.deny) {
      perms.push(`deny:${p}`);
    }
  }
  return perms;
}

async function parseClaudeSettings(filePath: string): Promise<ABOMEntry> {
  const raw = await readFile(filePath, 'utf-8');
  const settings = JSON.parse(raw) as ClaudeSettings;

  return {
    agentName: 'claude',
    configPath: filePath,
    mcpServers: extractMcpServers(settings),
    tools: settings.tools ?? [],
    models: settings.models,
    permissions: extractPermissions(settings),
  };
}

// --- CLAUDE.md / agent markdown config ---

const TOOL_PATTERNS = [
  /\btools?:\s*\[([^\]]+)]/gi,
  /\bAvailable tools?:\s*([\w,\s]+)/gi,
  /`([a-z_]+)`\s+tool/gi,
];

const MODEL_PATTERNS = [
  /\bmodel:\s*([\w.-]+)/gi,
  /\busing\s+(claude[\w.-]+|gpt[\w.-]+|gemini[\w.-]+)/gi,
];

const PERMISSION_PATTERNS = [
  /\bpermissions?:\s*([\w,\s]+)/gi,
  /\ballow(?:ed)?:\s*([\w,\s]+)/gi,
  /\bdisable[ds]?:\s*([\w,\s]+)/gi,
];

function extractMatches(text: string, patterns: RegExp[]): string[] {
  const results = new Set<string>();
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(text)) !== null) {
      if (match[1]) {
        // Split comma-separated values
        for (const part of match[1].split(/[,\n]/)) {
          const trimmed = part.trim().replace(/[`'"]/g, '');
          if (trimmed) results.add(trimmed);
        }
      }
    }
  }
  return [...results];
}

function extractMcpServersFromMarkdown(text: string): string[] {
  const servers = new Set<string>();
  // Look for MCP server references
  const mcpPattern = /mcp(?:\s+server)?[:\s]+([a-zA-Z0-9_-]+)/gi;
  let match: RegExpExecArray | null;
  while ((match = mcpPattern.exec(text)) !== null) {
    if (match[1]) servers.add(match[1]);
  }
  // Also look for @server/tool format
  const atPattern = /@([a-zA-Z0-9_-]+)\//g;
  while ((match = atPattern.exec(text)) !== null) {
    if (match[1]) servers.add(match[1]);
  }
  return [...servers];
}

async function parseAgentMarkdown(filePath: string): Promise<ABOMEntry> {
  const raw = await readFile(filePath, 'utf-8');
  const base = filePath.split('/').pop() ?? filePath;
  const agentName = base.replace(/\.(md|txt|json)$/i, '').toLowerCase();

  return {
    agentName,
    configPath: filePath,
    mcpServers: extractMcpServersFromMarkdown(raw),
    tools: extractMatches(raw, TOOL_PATTERNS),
    models: extractMatches(raw, MODEL_PATTERNS),
    permissions: extractMatches(raw, PERMISSION_PATTERNS),
  };
}

// --- .cursorrules ---

async function parseCursorRules(filePath: string): Promise<ABOMEntry> {
  const raw = await readFile(filePath, 'utf-8');

  return {
    agentName: 'cursor',
    configPath: filePath,
    mcpServers: extractMcpServersFromMarkdown(raw),
    tools: extractMatches(raw, TOOL_PATTERNS),
    models: extractMatches(raw, MODEL_PATTERNS),
    permissions: extractMatches(raw, PERMISSION_PATTERNS),
  };
}

// --- Copilot config ---

async function parseCopilotConfig(filePath: string): Promise<ABOMEntry> {
  const raw = await readFile(filePath, 'utf-8');

  let settings: Record<string, unknown> = {};
  try {
    settings = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    // YAML/plain text fallback — treat as markdown
    return {
      agentName: 'copilot',
      configPath: filePath,
      mcpServers: [],
      tools: extractMatches(raw, TOOL_PATTERNS),
      models: extractMatches(raw, MODEL_PATTERNS),
      permissions: [],
    };
  }

  const models: string[] = [];
  const modelVal = settings['model'] ?? settings['models'];
  if (typeof modelVal === 'string') models.push(modelVal);
  if (Array.isArray(modelVal)) {
    for (const m of modelVal) {
      if (typeof m === 'string') models.push(m);
    }
  }

  return {
    agentName: 'copilot',
    configPath: filePath,
    mcpServers: [],
    tools: [],
    models,
    permissions: [],
  };
}

// --- Main entry point ---

const GLOB_IGNORE = ['**/node_modules/**', '**/.git/**', '**/dist/**'];

export async function generateABOM(directory: string): Promise<ABOMEntry[]> {
  const entries: ABOMEntry[] = [];
  const globOpts = { cwd: directory, absolute: true, ignore: GLOB_IGNORE };

  // .claude/settings.json
  const claudeSettingsFiles = await glob('**/.claude/settings.json', globOpts);
  for (const f of claudeSettingsFiles) {
    try {
      entries.push(await parseClaudeSettings(f));
    } catch {
      // skip unparseable
    }
  }

  // CLAUDE.md
  const claudeMdFiles = await glob('**/CLAUDE.md', globOpts);
  for (const f of claudeMdFiles) {
    try {
      entries.push(await parseAgentMarkdown(f));
    } catch {
      // skip unparseable
    }
  }

  // .cursorrules
  const cursorRulesFiles = await glob('**/.cursorrules', globOpts);
  for (const f of cursorRulesFiles) {
    try {
      entries.push(await parseCursorRules(f));
    } catch {
      // skip unparseable
    }
  }

  // .github/copilot-instructions.md
  const copilotMdFiles = await glob('**/.github/copilot-instructions.md', globOpts);
  for (const f of copilotMdFiles) {
    try {
      entries.push(await parseAgentMarkdown(f));
    } catch {
      // skip unparseable
    }
  }

  // .copilot/config.json or .copilot/settings.json
  const copilotConfigFiles = await glob('**/.copilot/{config,settings}.json', globOpts);
  for (const f of copilotConfigFiles) {
    try {
      entries.push(await parseCopilotConfig(f));
    } catch {
      // skip unparseable
    }
  }

  return entries;
}

// Re-export individual parsers for testability
export {
  parseClaudeSettings,
  parseAgentMarkdown,
  parseCursorRules,
  parseCopilotConfig,
};

// Convenience: load a single agent config file by path
export async function generateABOMFromFile(filePath: string): Promise<ABOMEntry> {
  const base = filePath.split('/').pop() ?? '';
  const lower = filePath.toLowerCase();

  if (base === 'settings.json' && lower.includes('.claude')) return parseClaudeSettings(filePath);
  if (base === 'claude.md') return parseAgentMarkdown(filePath);
  if (base === '.cursorrules') return parseCursorRules(filePath);
  if (base === 'copilot-instructions.md') return parseAgentMarkdown(filePath);

  // Generic JSON
  return parseCopilotConfig(filePath);
}
