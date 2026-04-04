import type { Finding } from '../types.js';
import { toolRiskIndicators } from './patterns/tool-risk.js';

export interface ToolRiskProfile {
  serverName: string;
  toolName: string;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  riskFactors: string[];
}

export class ToolRiskClassifier {
  classify(mcpConfig: Record<string, unknown>): ToolRiskProfile[] {
    const profiles: ToolRiskProfile[] = [];

    const mcpServers = mcpConfig['mcpServers'];
    if (!mcpServers || typeof mcpServers !== 'object') {
      return profiles;
    }

    for (const [serverName, serverConfig] of Object.entries(mcpServers as Record<string, unknown>)) {
      if (!serverConfig || typeof serverConfig !== 'object') continue;

      const config = serverConfig as Record<string, unknown>;

      // Build a combined text from command + args for pattern matching
      const parts: string[] = [];
      if (typeof config['command'] === 'string') parts.push(config['command']);
      if (Array.isArray(config['args'])) {
        for (const arg of config['args']) {
          if (typeof arg === 'string') parts.push(arg);
        }
      }
      const combined = parts.join(' ');

      // Collect matched risk categories and their descriptions
      const matchedCategories = new Set<string>();
      const riskFactors: string[] = [];

      for (const indicator of toolRiskIndicators) {
        if (indicator.pattern.test(combined)) {
          if (!matchedCategories.has(indicator.category + ':' + indicator.description)) {
            matchedCategories.add(indicator.category + ':' + indicator.description);
            riskFactors.push(indicator.description);
          }
        }
      }

      // Collect matched category types (without descriptions) for scoring
      const categories = new Set<string>();
      for (const key of matchedCategories) {
        categories.add(key.split(':')[0]!);
      }

      const riskLevel = this._scoreRisk(categories);

      profiles.push({
        serverName,
        toolName: serverName,
        riskLevel,
        riskFactors,
      });
    }

    return profiles;
  }

  private _scoreRisk(categories: Set<string>): ToolRiskProfile['riskLevel'] {
    const has = (cat: string) => categories.has(cat);

    // Critical: destructive + private_data together
    if (has('destructive') && has('private_data')) return 'critical';

    // High: network_sink + private_data, code_exec, or elevated
    if (has('network_sink') && has('private_data')) return 'high';
    if (has('code_exec')) return 'high';
    if (has('elevated')) return 'high';

    // Medium: network_sink or file_write alone
    if (has('network_sink')) return 'medium';
    if (has('file_write')) return 'medium';

    return 'low';
  }

  toFindings(profiles: ToolRiskProfile[], sourceFile: string): Finding[] {
    const findings: Finding[] = [];

    for (const profile of profiles) {
      if (profile.riskLevel === 'low') continue;

      const severityMap: Record<ToolRiskProfile['riskLevel'], Finding['severity']> = {
        critical: 'critical',
        high: 'high',
        medium: 'medium',
        low: 'low',
      };

      findings.push({
        id: crypto.randomUUID(),
        severity: severityMap[profile.riskLevel],
        type: 'mcp_tool_risk',
        detector: 'regex',
        pattern: 'tool-risk',
        source: sourceFile,
        line: 1,
        column: 0,
        rawValue: profile.serverName,
        redactedValue: profile.serverName,
        context: `MCP server "${profile.serverName}" risk factors: ${profile.riskFactors.join(', ')}`,
        confidence: 0.7,
        recommendation: `Review MCP server "${profile.serverName}" — detected risk factors: ${profile.riskFactors.join(', ')}. Restrict permissions or use a safer alternative.`,
      });
    }

    return findings;
  }
}
