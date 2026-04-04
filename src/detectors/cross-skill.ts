// ============================================================
// agent-memory-guard — Cross-Skill Risk Analyzer
// Detect risky interactions between agent skills/tools
// ============================================================

import type { Severity } from '../types.js';
import type { ABOMEntry } from '../generators/abom.js';

export interface CrossSkillRisk {
  skills: string[];
  riskType: 'data-flow' | 'privilege-escalation' | 'resource-conflict';
  description: string;
  severity: Severity;
}

// ---------------------------------------------------------------------------
// Tool classification helpers
// ---------------------------------------------------------------------------

/** Keywords that indicate file-read capability */
const FILE_READ_KEYWORDS = [
  'read', 'file', 'fs', 'filesystem', 'cat', 'open', 'read_file',
  'read-file', 'readfile', 'view', 'fetch_file',
];

/** Keywords that indicate network-write / exfiltration capability */
const NETWORK_WRITE_KEYWORDS = [
  'http', 'fetch', 'request', 'post', 'send', 'upload', 'network',
  'webhook', 'api', 'curl', 'outbound', 'transmit', 'email',
];

/** Keywords that indicate destructive operations */
const DESTRUCTIVE_KEYWORDS = [
  'delete', 'remove', 'rm', 'drop', 'destroy', 'wipe', 'truncate',
  'kill', 'terminate', 'purge', 'overwrite',
];

/** Keywords that indicate elevated / privileged access */
const ELEVATED_KEYWORDS = [
  'admin', 'sudo', 'root', 'privileged', 'elevated', 'superuser',
  'system', 'exec', 'execute', 'run', 'shell', 'bash', 'cmd',
];

function hasAnyKeyword(items: string[], keywords: string[]): boolean {
  return items.some(item =>
    keywords.some(kw => item.toLowerCase().includes(kw)),
  );
}

function allTools(entry: ABOMEntry): string[] {
  return [...entry.tools, ...entry.mcpServers];
}

// ---------------------------------------------------------------------------
// Individual risk rules
// ---------------------------------------------------------------------------

/**
 * Rule: If one MCP server/tool has file-read AND another has network-write
 * in the same agent → data exfiltration risk.
 */
function detectDataExfilRisk(abom: ABOMEntry[]): CrossSkillRisk[] {
  const risks: CrossSkillRisk[] = [];

  for (const entry of abom) {
    const tools = allTools(entry);
    const fileReadTools = tools.filter(t =>
      FILE_READ_KEYWORDS.some(kw => t.toLowerCase().includes(kw)),
    );
    const networkWriteTools = tools.filter(t =>
      NETWORK_WRITE_KEYWORDS.some(kw => t.toLowerCase().includes(kw)),
    );

    if (fileReadTools.length > 0 && networkWriteTools.length > 0) {
      risks.push({
        skills: [...fileReadTools, ...networkWriteTools],
        riskType: 'data-flow',
        description:
          `Agent "${entry.agentName}" has both file-read tools (${fileReadTools.join(', ')}) ` +
          `and network-write tools (${networkWriteTools.join(', ')}). ` +
          'A compromised prompt could exfiltrate local files to an external endpoint.',
        severity: 'high',
      });
    }
  }

  return risks;
}

/**
 * Rule: If any tool has both destructive AND elevated capabilities
 * → privilege escalation risk.
 */
function detectPrivilegeEscalationRisk(abom: ABOMEntry[]): CrossSkillRisk[] {
  const risks: CrossSkillRisk[] = [];

  for (const entry of abom) {
    const tools = allTools(entry);

    const destructiveTools = tools.filter(t =>
      DESTRUCTIVE_KEYWORDS.some(kw => t.toLowerCase().includes(kw)),
    );
    const elevatedTools = tools.filter(t =>
      ELEVATED_KEYWORDS.some(kw => t.toLowerCase().includes(kw)),
    );

    if (destructiveTools.length > 0 && elevatedTools.length > 0) {
      risks.push({
        skills: [...destructiveTools, ...elevatedTools],
        riskType: 'privilege-escalation',
        description:
          `Agent "${entry.agentName}" combines destructive tools (${destructiveTools.join(', ')}) ` +
          `with elevated-access tools (${elevatedTools.join(', ')}). ` +
          'This combination may allow an attacker to cause irreversible system damage.',
        severity: 'critical',
      });
    }
  }

  return risks;
}

/**
 * Rule: If multiple agents share the same resource path → resource conflict.
 */
function detectResourceConflictRisk(abom: ABOMEntry[]): CrossSkillRisk[] {
  const risks: CrossSkillRisk[] = [];

  // Build a map: configDir → [agentName, …]
  const dirMap = new Map<string, string[]>();
  for (const entry of abom) {
    // Use the directory portion of the configPath as the "resource"
    const parts = entry.configPath.split('/');
    const dir = parts.slice(0, -1).join('/') || '/';
    const existing = dirMap.get(dir) ?? [];
    existing.push(entry.agentName);
    dirMap.set(dir, existing);
  }

  for (const [dir, agents] of dirMap) {
    if (agents.length > 1) {
      risks.push({
        skills: agents,
        riskType: 'resource-conflict',
        description:
          `Multiple agents (${agents.join(', ')}) share configuration directory "${dir}". ` +
          'Concurrent writes or conflicting permission models may cause unexpected behaviour.',
        severity: 'medium',
      });
    }
  }

  return risks;
}

/**
 * Rule: cross-agent data-flow — one agent reads files and another writes to
 * the network; risk even if split across separate agent entries.
 */
function detectCrossAgentDataFlow(abom: ABOMEntry[]): CrossSkillRisk[] {
  if (abom.length < 2) return [];

  const risks: CrossSkillRisk[] = [];

  const agentsWithFileRead = abom.filter(e => hasAnyKeyword(allTools(e), FILE_READ_KEYWORDS));
  const agentsWithNetworkWrite = abom.filter(e => hasAnyKeyword(allTools(e), NETWORK_WRITE_KEYWORDS));

  // Only flag cross-agent pairs (different agents)
  for (const reader of agentsWithFileRead) {
    for (const writer of agentsWithNetworkWrite) {
      if (reader.agentName === writer.agentName) continue;

      risks.push({
        skills: [reader.agentName, writer.agentName],
        riskType: 'data-flow',
        description:
          `Agent "${reader.agentName}" has file-read capabilities and agent "${writer.agentName}" ` +
          'has network-write capabilities. If these agents share memory or communicate, ' +
          'sensitive files could be exfiltrated.',
        severity: 'high',
      });
    }
  }

  return risks;
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

export function analyzeCrossSkillRisks(abom: ABOMEntry[]): CrossSkillRisk[] {
  return [
    ...detectDataExfilRisk(abom),
    ...detectPrivilegeEscalationRisk(abom),
    ...detectResourceConflictRisk(abom),
    ...detectCrossAgentDataFlow(abom),
  ];
}
