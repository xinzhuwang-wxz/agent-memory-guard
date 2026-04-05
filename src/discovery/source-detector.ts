import type { MemorySource, ScanOptions, ScanOptionsV2 } from '../types.js';
import { discoverAgentConfigs } from '../sources/agent-config.js';
import { discoverGenericFiles } from '../sources/generic-file.js';
import { discoverMemoryFiles } from '../sources/memory-file.js';
import { discoverMcpConfigs } from '../sources/mcp-config.js';
import { discoverChatHistory } from '../sources/chat-history.js';
import { discoverToolLogs } from '../sources/tool-log.js';
import { discoverGitHistory } from '../sources/git-scanner.js';
import { discoverStagedChanges, discoverDiffChanges } from '../sources/staged-scanner.js';
import { discoverGlobalSources } from './agent-paths.js';
import { discoverDockerFiles } from '../sources/docker-scanner.js';
import { discoverChromaDBs } from '../sources/vector-chroma.js';
import { discoverPinecone } from '../sources/vector-pinecone.js';
import { discoverSkills } from '../sources/skill-inspector.js';

export class SourceDetector {
  async discover(options: ScanOptions): Promise<MemorySource[]> {
    const { directory, sourceFilter, disableGit, gitDepth } = options;
    const allSources: MemorySource[] = [];

    // Run all discovery functions
    const [agentConfigs, genericFiles, memoryFiles, mcpConfigs, chatHistory, toolLogs, dockerFiles, skills] = await Promise.all([
      discoverAgentConfigs(directory).catch(() => [] as MemorySource[]),
      discoverGenericFiles(directory).catch(() => [] as MemorySource[]),
      discoverMemoryFiles(directory).catch(() => [] as MemorySource[]),
      discoverMcpConfigs(directory).catch(() => [] as MemorySource[]),
      discoverChatHistory(directory).catch(() => [] as MemorySource[]),
      discoverToolLogs(directory).catch(() => [] as MemorySource[]),
      discoverDockerFiles(directory).catch(() => [] as MemorySource[]),
      discoverSkills(directory).catch(() => [] as MemorySource[]),
    ]);

    allSources.push(...agentConfigs, ...genericFiles, ...memoryFiles, ...mcpConfigs, ...chatHistory, ...toolLogs, ...dockerFiles, ...skills);

    // Staged/diff scanning takes precedence over normal git history
    if (options.staged) {
      const stagedSources = await discoverStagedChanges(directory).catch(() => [] as MemorySource[]);
      allSources.push(...stagedSources);
    } else if (options.diffRef) {
      const diffSources = await discoverDiffChanges(directory, options.diffRef).catch(() => [] as MemorySource[]);
      allSources.push(...diffSources);
    } else if (!disableGit) {
      // Discover git history unless disabled
      const gitSources = await discoverGitHistory(directory, gitDepth).catch(() => [] as MemorySource[]);
      allSources.push(...gitSources);
    }

    // Discover global agent configs if --global flag is set
    if (options.scanGlobal) {
      const globalSources = await discoverGlobalSources().catch(() => [] as MemorySource[]);
      allSources.push(...globalSources);
    }

    // v2: Vector DB sources — only when relevant options are present
    // Guard: skip old vector discovery when VectorScanner is active (new deep audit path)
    const optionsV2 = options as ScanOptionsV2;
    const vectorScannerActive = optionsV2.vectorStages !== undefined || optionsV2.pgvectorUrl !== undefined || optionsV2.vectorStore !== undefined;
    if (!vectorScannerActive && (optionsV2.chromaPath || optionsV2.pineconeKey)) {
      const [chromaSources, pineconeSources] = await Promise.all([
        discoverChromaDBs(directory, optionsV2.chromaPath).catch(() => [] as MemorySource[]),
        (optionsV2.pineconeKey && optionsV2.pineconeIndex)
          ? discoverPinecone(optionsV2.pineconeKey, optionsV2.pineconeIndex).catch(() => [] as MemorySource[])
          : Promise.resolve([] as MemorySource[]),
      ]);
      allSources.push(...chromaSources, ...pineconeSources);
    }

    // Apply source type filter if specified
    if (sourceFilter && sourceFilter.length > 0) {
      return allSources.filter(s => sourceFilter.includes(s.type));
    }

    // Deduplicate by path
    const seen = new Set<string>();
    return allSources.filter(s => {
      if (seen.has(s.path)) return false;
      seen.add(s.path);
      return true;
    });
  }
}
