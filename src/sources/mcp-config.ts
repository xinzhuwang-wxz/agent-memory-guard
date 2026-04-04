import { resolve } from 'node:path';
import type { MemorySource, TextChunk } from '../types.js';
import { readFileIfExists } from './base.js';
import { ToolRiskClassifier } from '../detectors/tool-risk.js';

export async function discoverMcpConfigs(directory: string): Promise<MemorySource[]> {
  const sources: MemorySource[] = [];
  const files = [
    '.claude/settings.json',
    '.claude/settings.local.json',
    // Also check if directory IS the .claude dir (e.g., scanning ~/.claude directly)
    'settings.json',
    'settings.local.json',
  ];

  for (const file of files) {
    const fullPath = resolve(directory, file);
    const content = await readFileIfExists(fullPath);
    if (content !== null) {
      sources.push({
        type: 'mcp-config',
        name: file,
        path: fullPath,
        async *scan(): AsyncGenerator<TextChunk> {
          const c = await readFileIfExists(fullPath);
          if (!c) return;

          // Parse and extract MCP-specific sections for targeted scanning
          try {
            const config = JSON.parse(c);

            // Run tool risk classification on the parsed config
            const classifier = new ToolRiskClassifier();
            const riskProfiles = classifier.classify(config as Record<string, unknown>);
            const toolRiskFindings = classifier.toFindings(riskProfiles, fullPath);

            // Scan mcpServers section specifically
            if (config.mcpServers) {
              const mcpText = JSON.stringify(config.mcpServers, null, 2);
              yield {
                text: mcpText,
                sourceFile: fullPath,
                lineStart: 1,
                lineEnd: mcpText.split('\n').length,
                metadata: { format: 'mcp-config', section: 'mcpServers', toolRiskFindings },
              };
            }

            // Also scan the full file for credentials
            yield {
              text: c,
              sourceFile: fullPath,
              lineStart: 1,
              lineEnd: c.split('\n').length,
              metadata: { format: 'json', section: 'full' },
            };
          } catch {
            // If not valid JSON, scan as text
            yield {
              text: c,
              sourceFile: fullPath,
              lineStart: 1,
              lineEnd: c.split('\n').length,
              metadata: { format: 'text' },
            };
          }
        },
      });
    }
  }

  return sources;
}
