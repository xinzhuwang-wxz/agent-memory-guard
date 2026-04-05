#!/usr/bin/env node
import { Command } from 'commander';
import { writeFile, readFile, access, chmod, mkdir, unlink } from 'node:fs/promises';
import { resolve, join, dirname } from 'node:path';
import ora from 'ora';
import { Scanner } from './scanner.js';
import type { SourceType } from './types.js';
import { VERSION } from './version.js';
import { HOOK_MARKER_START, HOOK_MARKER_END, HOOK_SCRIPT } from './hook-constants.js';

function createSpinner(text: string, suppress = false) {
  if (suppress) return { stop() {}, fail(_msg: string) {} };
  return ora({ text, color: 'cyan' }).start();
}

const VALID_SOURCES: SourceType[] = [
  'agent-config', 'memory-file', 'chat-history',
  'tool-log', 'mcp-config', 'git-commit',
  'vector-chroma', 'vector-pinecone', 'vector-pgvector',
];

interface ScanOpts {
  showRaw?: boolean;
  json?: boolean;
  html?: boolean;
  sarif?: boolean;
  source?: string;
  verbose?: boolean;
  git?: boolean;
  gitDepth?: string;
  filter?: boolean;
  global?: boolean;
  staged?: boolean;
  diff?: string;
  // Policy Engine
  policy?: string;
  preset?: string;
  // Baseline
  saveBaseline?: boolean;
  checkBaseline?: boolean;
  // Confidence Thresholding
  confidenceMin?: string;
  severityMap?: string;
  // Custom patterns
  patterns?: string;
  // Anonymizer
  redactMode?: string;
  exportMapping?: string;
  // Compliance framework selection
  complianceFramework?: string;
}

const program = new Command();

program
  .name('agent-memory-guard')
  .description("Scan your AI agent's memory for PII, secrets, and sensitive data")
  .version(VERSION);

program
  .command('scan')
  .description('Scan agent memory sources for sensitive data')
  .argument('[directory]', 'Directory to scan', '.')
  .option('--show-raw', 'Show unredacted sensitive values')
  .option('--json', 'Output JSON format')
  .option('--html', 'Generate HTML report')
  .option('--sarif', 'Output SARIF JSON to stdout (for GitHub Code Scanning)')
  .option('--source <type>', 'Only scan a specific source type')
  .option('--verbose', 'Show detailed discovery information')
  .option('--no-git', 'Disable git history scanning')
  .option('--git-depth <n>', 'Number of git commits to scan', '50')
  .option('--no-filter', 'Disable false positive filtering (confidence adjuster)')
  .option('--global', 'Also scan global agent configs (~/.claude/, ~/.cursor/)')
  .option('--staged', 'Scan only staged changes (for pre-commit hooks)')
  .option('--diff <ref>', 'Scan only changes since ref (e.g., --diff HEAD~5, --diff main)')
  .option('--policy <path>', 'Path to policy config file (.amg.policy.json)')
  .option('--preset <preset>', 'Policy preset: strict | balanced | permissive')
  .option('--save-baseline', 'Save current findings as baseline')
  .option('--check-baseline', 'Compare findings against saved baseline')
  .option('--confidence-min <number>', 'Filter findings below this confidence (0-1)')
  .option('--severity-map <path>', 'Path to JSON file with type→severity overrides')
  .option('--patterns <dir>', 'Override directory containing .amg/patterns/ custom JSON pattern files')
  .option('--redact-mode <mode>', 'Anonymization mode for output: redact|replace|hash (default: redact)', 'redact')
  .option('--export-mapping <file>', 'Write original→anonymized value mapping to a JSON file')
  // v2 flags
  .option('--llm <mode>', 'Enable LLM detection: local (Ollama) | api (Claude/OpenAI)')
  .option('--llm-model <name>', 'LLM model name')
  .option('--chroma-path <path>', 'Path to Chroma SQLite database')
  .option('--pinecone-key <key>', 'Pinecone API key (prefer PINECONE_API_KEY env var)')
  .option('--pinecone-index <name>', 'Pinecone index name')
  .option('--compliance', 'Enable GDPR/EU AI Act compliance mapping')
  .option('--compliance-framework <framework>', 'Compliance framework: gdpr|hipaa|soc2|pci-dss|nist|all (implies --compliance)')
  .option('--no-sample', 'Disable large file sampling (scan full files)')
  .option('--no-cache', 'Disable incremental scan cache')
  .option('--strict-cache', 'Use content hash for cache validation (slower but more accurate)')
  .option('--timeout <seconds>', 'Time budget for scan (skip remaining sources after timeout)')
  // Vector deep audit flags
  .option('--pgvector-url <url>', 'PostgreSQL connection string for pgvector (prefer PG_VECTOR_URL env var)')
  .option('--pgvector-table <name>', 'Table name containing vectors')
  .option('--pgvector-embedding <col>', 'Embedding column name (default: "embedding")')
  .option('--pgvector-text <col>', 'Text content column name (default: "content")')
  .option('--vector-stages <stages>', 'Comma-separated stage numbers to run (default: "1,2")')
  .option('--vector-strategy <mode>', 'Scan strategy: layered|budget')
  .option('--vector-budget <seconds>', 'Time budget for vector scanning (implies --vector-strategy budget)')
  .option('--embedding-endpoint <url>', 'Custom embedding API endpoint for Stage 4 inversion probing')
  .action(async (directory: string, opts: ScanOpts & Record<string, unknown>) => {
    // Validate directory exists
    const resolvedDir = resolve(directory);
    try {
      await access(resolvedDir);
    } catch {
      console.error(`Error: directory "${resolvedDir}" does not exist.`);
      process.exit(2);
    }

    // Validate --source flag
    if (opts.source && !VALID_SOURCES.includes(opts.source as SourceType)) {
      console.error(`Invalid source type: "${opts.source}". Valid types: ${VALID_SOURCES.join(', ')}`);
      process.exit(2);
    }

    const scanner = new Scanner();

    // Suppress spinner for machine-readable outputs (JSON/SARIF) — they need clean stdout
    const isMachineOutput = opts.json || opts.sarif;
    const spinner = createSpinner('Discovering agent memory sources...', isMachineOutput);

    try {
      const gitDepth = opts.gitDepth ? parseInt(opts.gitDepth, 10) : 50;
      const confidenceMin = opts.confidenceMin ? parseFloat(opts.confidenceMin) : undefined;
      // --compliance-framework implies --compliance
      const complianceFramework = opts.complianceFramework as string | undefined;
      if (complianceFramework) {
        const validFrameworks = ['gdpr', 'hipaa', 'soc2', 'pci-dss', 'nist', 'all'];
        if (!validFrameworks.includes(complianceFramework)) {
          console.error(`Invalid --compliance-framework: "${complianceFramework}". Valid values: ${validFrameworks.join(', ')}`);
          process.exit(2);
        }
        // Force compliance mode on
        opts['compliance'] = true;
      }

      const hasV2Flags = opts['llm'] || opts['chromaPath'] || opts['pineconeKey'] ||
        opts['compliance'] || opts['timeout'] || opts['noCache'] === true || opts['noSample'] === true || opts['strictCache'] ||
        opts['pgvectorUrl'] || opts['vectorStages'] || opts['vectorStrategy'] || opts['vectorBudget'] || opts['embeddingEndpoint'];

      const baseOptions = {
        directory,
        showRaw: opts.showRaw ?? false,
        sourceFilter: opts.source ? [opts.source as SourceType] : undefined,
        verbose: opts.verbose ?? false,
        disableGit: opts.git === false,
        gitDepth: Number.isFinite(gitDepth) ? gitDepth : 50,
        enableFilter: opts.filter !== false,
        scanGlobal: opts.global ?? false,
        staged: opts.staged ?? false,
        diffRef: opts.diff,
        policyPath: opts.policy,
        preset: opts.preset as 'strict' | 'balanced' | 'permissive' | undefined,
        saveBaseline: opts.saveBaseline ?? false,
        checkBaseline: opts.checkBaseline ?? false,
        confidenceMin: Number.isFinite(confidenceMin) ? confidenceMin : undefined,
        severityMapPath: opts.severityMap,
        patternsDir: opts.patterns,
      };

      const report = hasV2Flags
        ? await scanner.scanV2({
            ...baseOptions,
            llm: (opts['llm'] as 'local' | 'api') || false,
            llmModel: opts['llmModel'] as string | undefined,
            chromaPath: opts['chromaPath'] as string | undefined,
            pineconeKey: (opts['pineconeKey'] as string | undefined) ?? process.env['PINECONE_API_KEY'],
            pineconeIndex: opts['pineconeIndex'] as string | undefined,
            compliance: Boolean(opts['compliance']),
            noSample: opts['sample'] === false,
            noCache: opts['cache'] === false,
            strictCache: Boolean(opts['strictCache']),
            timeout: opts['timeout'] ? parseInt(String(opts['timeout']), 10) : undefined,
            pgvectorUrl: (opts['pgvectorUrl'] as string | undefined) ?? process.env['PG_VECTOR_URL'],
            pgvectorTable: opts['pgvectorTable'] as string | undefined,
            pgvectorEmbeddingCol: opts['pgvectorEmbedding'] as string | undefined,
            pgvectorTextCol: opts['pgvectorText'] as string | undefined,
            vectorStages: opts['vectorStages']
              ? String(opts['vectorStages']).split(',').map(Number)
              : undefined,
            vectorStrategy: opts['vectorStrategy'] as string | undefined,
            vectorBudget: opts['vectorBudget'] ? parseInt(String(opts['vectorBudget']), 10) : undefined,
            embeddingEndpoint: opts['embeddingEndpoint'] as string | undefined,
          })
        : await scanner.scan(baseOptions);

      spinner.stop();

      // Print baseline diff if requested
      if (opts.checkBaseline && report.baselineResult) {
        const br = report.baselineResult;
        console.log(`\n  Baseline comparison: ${br.newCount} NEW / ${br.resolvedCount} RESOLVED / ${br.unchangedCount} UNCHANGED`);
      } else if (opts.checkBaseline && !report.baselineResult) {
        console.log('\n  No baseline found. Run with --save-baseline first.');
      }

      if (opts.saveBaseline) {
        console.log(`\n  Baseline saved to ${join(directory, '.amg', 'baseline.json')}`);
      }

      // Validate redact mode
      const validRedactModes = ['redact', 'replace', 'hash'];
      if (opts.redactMode && !validRedactModes.includes(opts.redactMode)) {
        console.error(`Invalid --redact-mode: "${opts.redactMode}". Valid modes: ${validRedactModes.join(', ')}`);
        process.exit(2);
      }
      const redactMode = (opts.redactMode ?? 'redact') as 'redact' | 'replace' | 'hash';

      if (opts.sarif) {
        const { renderSarifReport } = await import('./reporters/sarif.js');
        console.log(renderSarifReport(report));
      } else if (opts.json) {
        const { renderJsonReport: renderJson } = await import('./reporters/json.js');
        console.log(renderJson(report, { showRaw: opts.showRaw }));
      } else {
        const { renderTerminalReport: renderTerminal } = await import('./reporters/terminal.js');
        console.log(renderTerminal(report, { showRaw: opts.showRaw, verbose: opts.verbose }));
      }

      // v2: Compliance report if --compliance flag
      if (opts['compliance'] && 'complianceFindings' in report) {
        const { renderComplianceReport } = await import('./reporters/compliance.js');
        const v2Report = report as import('./types.js').ScanReportV2;
        let complianceFindings = v2Report.complianceFindings ?? [];

        // Re-map with the selected framework if one was specified
        if (complianceFramework && complianceFramework !== 'gdpr' && complianceFramework !== 'all') {
          const { mapFindings: mapWithFramework } = await import('./compliance/mapper.js');
          const frameworkKey = complianceFramework as import('./compliance/mapper.js').FrameworkKey;
          complianceFindings = mapWithFramework(report.findings, [frameworkKey]);
        } else if (complianceFramework === 'all') {
          const { mapFindings: mapWithFramework } = await import('./compliance/mapper.js');
          complianceFindings = mapWithFramework(report.findings, ['all']);
        }

        if (complianceFindings.length > 0) {
          console.log(renderComplianceReport(complianceFindings));
        }
      }

      // v2: Show LLM status
      if (opts['llm'] && 'llmStatus' in report) {
        const v2Report = report as import('./types.js').ScanReportV2;
        if (v2Report.llmStatus === 'unavailable') {
          console.error('\n  ⚠ LLM unavailable — results are regex/NER only');
        } else if (v2Report.llmStatus === 'complete') {
          console.log('\n  ✓ LLM analysis complete');
        }
      }

      // Export anonymizer mapping if requested
      if (opts.exportMapping && report.findings.length > 0) {
        const { buildMapping } = await import('./anonymizer/mapping.js');
        const { anonymize } = await import('./anonymizer/strategies.js');
        const mapping = buildMapping(report.findings, (f) => anonymize(f, redactMode));
        const mappingPath = resolve(opts.exportMapping);
        const mappingDir = dirname(mappingPath);
        await mkdir(mappingDir, { recursive: true });
        await writeFile(mappingPath, JSON.stringify(mapping, null, 2), 'utf-8');
        console.error(`\n  Mapping exported to ${mappingPath}`);
      }

      if (opts.html) {
        const { renderHtmlReport } = await import('./reporters/html.js');
        const html = renderHtmlReport(report, { showRaw: opts.showRaw });
        const htmlPath = resolve(directory, 'agent-memory-report.html');
        await writeFile(htmlPath, html);
        console.log(`\n  📄 Full report: ${htmlPath}`);
      }

      // Exit code: use policy engine result if policy is active, else legacy behaviour
      if (opts.policy || opts.preset) {
        process.exit(report.policyFailed ? 1 : 0);
      } else {
        const hasCriticalOrHigh = report.findings.some(
          f => f.severity === 'critical' || f.severity === 'high',
        );
        process.exit(hasCriticalOrHigh ? 1 : 0);
      }
    } catch (error) {
      spinner.fail('Scan failed');
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(2);
    }
  });

program
  .command('list-sources')
  .description('Show detected agent memory sources without scanning')
  .argument('[directory]', 'Directory to check', '.')
  .option('--global', 'Also scan global agent configs')
  .action(async (directory: string, lsOpts: { global?: boolean }) => {
    try {
      const { SourceDetector } = await import('./discovery/source-detector.js');
      const detector = new SourceDetector();
      const sources = await detector.discover({ directory, scanGlobal: lsOpts.global });

      if (sources.length === 0) {
        console.log('No agent memory sources found in this directory.');
        return;
      }

      console.log(`\nFound ${sources.length} memory source${sources.length !== 1 ? 's' : ''}:\n`);
      for (const source of sources) {
        console.log(`  [${source.type}] ${source.name}`);
        console.log(`    ${source.path}`);
      }
      console.log('');
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(2);
    }
  });

program
  .command('ci')
  .description('CI mode — minimal output with structured exit code')
  .argument('[directory]', 'Directory to scan', '.')
  .option('--preset <preset>', 'Policy preset (strict, balanced, permissive)')
  .option('--policy <path>', 'Path to policy file')
  .option('--staged', 'Scan only staged changes')
  .option('--check-baseline', 'Compare against baseline')
  .action(async (directory: string, ciOpts: { preset?: string; policy?: string; staged?: boolean; checkBaseline?: boolean }) => {
    try {
      const scanner = new Scanner();
      const report = await scanner.scan({
        directory,
        preset: ciOpts.preset as 'strict' | 'balanced' | 'permissive' | undefined,
        policyPath: ciOpts.policy,
        staged: ciOpts.staged,
        checkBaseline: ciOpts.checkBaseline,
      });

      let criticals = 0, highs = 0, mediums = 0;
      for (const f of report.findings) {
        if (f.severity === 'critical') criticals++;
        else if (f.severity === 'high') highs++;
        else if (f.severity === 'medium') mediums++;
      }

      console.log(
        `agent-memory-guard: ${report.findings.length} finding${report.findings.length !== 1 ? 's' : ''} ` +
          `(${criticals} critical, ${highs} high, ${mediums} medium) ` +
          `| Risk: ${report.riskScore.overall}/10 ${report.riskScore.grade}`,
      );

      process.exit(criticals + highs > 0 ? 1 : 0);
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(2);
    }
  });

program
  .command('install-hook')
  .description('Install agent-memory-guard as a git pre-commit hook')
  .action(async () => {
    const gitDir = resolve('.git');

    try {
      await access(gitDir);
    } catch {
      console.error('Error: No .git directory found. Run this command from the root of a git repository.');
      process.exit(1);
    }

    const hooksDir = join(gitDir, 'hooks');
    const hookPath = join(hooksDir, 'pre-commit');

    try {
      // Ensure hooks directory exists
      await mkdir(hooksDir, { recursive: true });

      let existingContent = '';
      try {
        existingContent = await readFile(hookPath, 'utf8');
      } catch {
        // Hook file does not exist yet
      }

      if (existingContent.includes(HOOK_MARKER_START)) {
        console.log('agent-memory-guard pre-commit hook is already installed.');
        return;
      }

      let newContent: string;
      if (existingContent.length > 0) {
        // Append to existing hook
        newContent = existingContent.trimEnd() + '\n\n' + HOOK_SCRIPT;
      } else {
        newContent = HOOK_SCRIPT;
      }

      await writeFile(hookPath, newContent, 'utf8');
      await chmod(hookPath, 0o755);

      console.log('Pre-commit hook installed. Agent memory will be scanned before each commit.');
    } catch (error) {
      console.error('Failed to install hook:', error instanceof Error ? error.message : String(error));
      process.exit(1);
    }
  });

program
  .command('uninstall-hook')
  .description('Remove agent-memory-guard from the git pre-commit hook')
  .action(async () => {
    const gitDir = resolve('.git');

    try {
      await access(gitDir);
    } catch {
      console.error('Error: No .git directory found. Run this command from the root of a git repository.');
      process.exit(1);
    }

    const hookPath = join(gitDir, 'hooks', 'pre-commit');

    try {
      const content = await readFile(hookPath, 'utf8');

      if (!content.includes(HOOK_MARKER_START)) {
        console.log('agent-memory-guard pre-commit hook is not installed.');
        return;
      }

      // Remove the agent-memory-guard section
      const lines = content.split('\n');
      const filtered: string[] = [];
      let inBlock = false;

      for (const line of lines) {
        if (line.trim() === HOOK_MARKER_START) {
          inBlock = true;
          // Also remove the preceding blank line if present
          const last = filtered[filtered.length - 1];
          if (filtered.length > 0 && last !== undefined && last.trim() === '') {
            filtered.pop();
          }
          continue;
        }
        if (inBlock) {
          if (line.trim() === HOOK_MARKER_END) {
            inBlock = false;
          }
          continue;
        }
        filtered.push(line);
      }

      const newContent = filtered.join('\n');

      if (newContent.trim().length === 0) {
        // Nothing left in the file — remove it
        await unlink(hookPath);
      } else {
        await writeFile(hookPath, newContent, 'utf8');
      }

      console.log('Pre-commit hook removed.');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        console.log('No pre-commit hook file found.');
        return;
      }
      console.error('Failed to uninstall hook:', error instanceof Error ? error.message : String(error));
      process.exit(1);
    }
  });

const DEFAULT_IGNORE_CONTENT = `node_modules/
dist/
.git/
coverage/
*.min.js
package-lock.json
`;

interface InitOpts {
  githubActions?: boolean;
  policy?: string;
  ignore?: boolean;
  all?: boolean;
}

program
  .command('init')
  .description('Generate configuration files for agent-memory-guard')
  .option('--github-actions', 'Generate .github/workflows/memory-guard.yml')
  .option('--policy <preset>', 'Generate .amg.policy.json with a preset (strict, balanced, permissive)')
  .option('--ignore', 'Generate .memoryguardignore with sensible defaults')
  .option('--all', 'Generate all configuration files')
  .action(async (opts: InitOpts) => {
    const generateGithubActions = opts.all ?? opts.githubActions ?? false;
    const generatePolicy = opts.all ? 'balanced' : (opts.policy ?? null);
    const generateIgnore = opts.all ?? opts.ignore ?? false;

    if (!generateGithubActions && generatePolicy === null && !generateIgnore) {
      console.log('No files selected. Use --github-actions, --policy <preset>, --ignore, or --all.');
      console.log('Run `amg init --help` for usage.');
      return;
    }

    const created: string[] = [];
    const skipped: string[] = [];

    async function fileExists(filePath: string): Promise<boolean> {
      try {
        await access(filePath);
        return true;
      } catch {
        return false;
      }
    }

    if (generateGithubActions) {
      const workflowPath = resolve('.github', 'workflows', 'memory-guard.yml');
      if (await fileExists(workflowPath)) {
        skipped.push(workflowPath);
      } else {
        const { GITHUB_ACTIONS_WORKFLOW } = await import('./templates/github-actions.js');
        await mkdir(dirname(workflowPath), { recursive: true });
        await writeFile(workflowPath, GITHUB_ACTIONS_WORKFLOW, 'utf8');
        created.push(workflowPath);
      }
    }

    if (generatePolicy !== null) {
      const validPresets = ['strict', 'balanced', 'permissive'];
      if (!validPresets.includes(generatePolicy)) {
        console.error(`Invalid preset: "${generatePolicy}". Valid presets: ${validPresets.join(', ')}`);
        process.exit(2);
      }
      const policyPath = resolve('.amg.policy.json');
      if (await fileExists(policyPath)) {
        skipped.push(policyPath);
      } else {
        const { PRESETS } = await import('./policy/presets.js');
        const preset = PRESETS[generatePolicy as 'strict' | 'balanced' | 'permissive'];
        const content = JSON.stringify({ preset: generatePolicy, ...preset }, null, 2) + '\n';
        await writeFile(policyPath, content, 'utf8');
        created.push(policyPath);
      }
    }

    if (generateIgnore) {
      const ignorePath = resolve('.memoryguardignore');
      if (await fileExists(ignorePath)) {
        skipped.push(ignorePath);
      } else {
        await writeFile(ignorePath, DEFAULT_IGNORE_CONTENT, 'utf8');
        created.push(ignorePath);
      }
    }

    if (created.length > 0) {
      console.log('\nCreated:');
      for (const f of created) {
        console.log(`  ${f}`);
      }
    }

    if (skipped.length > 0) {
      console.log('\nSkipped (already exists):');
      for (const f of skipped) {
        console.log(`  ${f}`);
      }
    }

    if (created.length === 0 && skipped.length > 0) {
      console.log('\nAll selected files already exist. Nothing was created.');
    }
  });

// ---------------------------------------------------------------------------
// sbom command
// ---------------------------------------------------------------------------

program
  .command('sbom')
  .description('Generate a Software Bill of Materials from dependency files')
  .argument('[directory]', 'Directory to scan', '.')
  .option('--json', 'Output JSON format')
  .action(async (directory: string, opts: { json?: boolean }) => {
    const spinner = createSpinner('Scanning dependency files…', opts.json);
    try {
      const { generateSBOM } = await import('./generators/sbom.js');
      const entries = await generateSBOM(resolve(directory));
      spinner.stop();

      if (opts.json) {
        console.log(JSON.stringify(entries, null, 2));
        return;
      }

      if (entries.length === 0) {
        console.log('No dependency files found.');
        return;
      }

      console.log(`\nSoftware Bill of Materials — ${entries.length} dependencies\n`);
      for (const e of entries) {
        console.log(`  [${e.type.padEnd(5)}] ${e.name}@${e.version}${e.license ? ` (${e.license})` : ''}`);
        console.log(`         ${e.source}`);
      }
      console.log('');
    } catch (error) {
      spinner.fail('SBOM generation failed');
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(2);
    }
  });

// ---------------------------------------------------------------------------
// abom command
// ---------------------------------------------------------------------------

program
  .command('abom')
  .description('Generate an Agent Bill of Materials from agent configuration files')
  .argument('[directory]', 'Directory to scan', '.')
  .option('--json', 'Output JSON format')
  .option('--cross-skill', 'Include cross-skill risk analysis')
  .action(async (directory: string, opts: { json?: boolean; crossSkill?: boolean }) => {
    const spinner = createSpinner('Scanning agent configs…', opts.json);
    try {
      const { generateABOM } = await import('./generators/abom.js');
      const entries = await generateABOM(resolve(directory));
      spinner.stop();

      function printAbomEntries(items: typeof entries) {
        console.log(`\nAgent Bill of Materials — ${items.length} agent(s)\n`);
        for (const e of items) {
          console.log(`  Agent:       ${e.agentName}`);
          console.log(`  Config:      ${e.configPath}`);
          if (e.mcpServers.length > 0) console.log(`  MCP Servers: ${e.mcpServers.join(', ')}`);
          if (e.tools.length > 0) console.log(`  Tools:       ${e.tools.join(', ')}`);
          if (e.models && e.models.length > 0) console.log(`  Models:      ${e.models.join(', ')}`);
          if (e.permissions.length > 0) console.log(`  Permissions: ${e.permissions.join(', ')}`);
          console.log('');
        }
      }

      if (opts.crossSkill) {
        const { analyzeCrossSkillRisks } = await import('./detectors/cross-skill.js');
        const risks = analyzeCrossSkillRisks(entries);

        if (opts.json) {
          console.log(JSON.stringify({ entries, risks }, null, 2));
          return;
        }

        printAbomEntries(entries);

        if (risks.length > 0) {
          console.log(`Cross-Skill Risks — ${risks.length} risk(s) detected\n`);
          for (const r of risks) {
            console.log(`  [${r.severity.toUpperCase()}] ${r.riskType}`);
            console.log(`  Skills:      ${r.skills.join(', ')}`);
            console.log(`  ${r.description}`);
            console.log('');
          }
        } else {
          console.log('No cross-skill risks detected.\n');
        }
        return;
      }

      if (opts.json) {
        console.log(JSON.stringify(entries, null, 2));
        return;
      }

      if (entries.length === 0) {
        console.log('No agent configuration files found.');
        return;
      }

      printAbomEntries(entries);
    } catch (error) {
      spinner.fail('ABOM generation failed');
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(2);
    }
  });

// ---------------------------------------------------------------------------
// clients command
// ---------------------------------------------------------------------------

program
  .command('clients')
  .description('Detect installed AI agent clients (Claude Code, Cursor, VS Code, etc.)')
  .action(async () => {
    try {
      const { detectClients } = await import('./discovery/client-detector.js');
      const clients = await detectClients();

      if (clients.length === 0) {
        console.log('No AI agent clients detected.');
        return;
      }

      console.log(`\nDetected ${clients.length} AI agent client${clients.length !== 1 ? 's' : ''}:\n`);
      for (const client of clients) {
        const ver = client.version ? ` v${client.version}` : '';
        console.log(`  ${client.name}${ver}`);
        console.log(`    ${client.configPath}`);
      }
      console.log('');
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(2);
    }
  });

// Show help and exit 0 when invoked with no arguments
if (process.argv.length <= 2) {
  program.outputHelp();
  process.exit(0);
}

program.parse();
