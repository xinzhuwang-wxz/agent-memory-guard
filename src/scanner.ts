import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import type { ScanOptions, ScanOptionsV2, ScanReport, ScanReportV2, Finding, SourceSummary, SourceError, Severity, PerformanceMetrics, ScanStrategy, VectorStoreOptions } from './types.js';
import { SourceDetector } from './discovery/source-detector.js';
import { DetectionEngine } from './detectors/index.js';
import { ConfidenceAdjuster } from './detectors/confidence-adjuster.js';
import { IgnoreFilter } from './discovery/ignore.js';
import { computeRiskScore } from './scoring.js';
import { VERSION } from './version.js';
import { PolicyEngine } from './policy/engine.js';
import { BaselineManager } from './baseline/manager.js';
import { CustomPatternLoader } from './detectors/custom-loader.js';
import { detectCI } from './discovery/ci-detector.js';
import { ScanCache } from './cache/scan-cache.js';
import { BloomFilter } from './filters/bloom.js';
import { entropyFilter, countFilteredLines } from './filters/entropy-filter.js';
import { prioritizeSources, applyTimeout } from './filters/priority-queue.js';
import { sampleFile, isSampled } from './filters/sampler.js';
import { mapFindings } from './compliance/mapper.js';
import { CrossSourceAnalyzerImpl } from './correlation/analyzer.js';

export class Scanner {
  private detector = new SourceDetector();

  private async prepareScan(options: ScanOptions) {
    const patternSourceDir = options.patternsDir ?? options.directory;
    const customPatterns = await CustomPatternLoader.load(patternSourceDir);
    const engine = new DetectionEngine({
      enableNer: options.enableNer ?? true,
      extraPatterns: customPatterns.length > 0 ? customPatterns : undefined,
    });
    const ignoreFilter = await IgnoreFilter.load(options.directory);
    let sources = await this.detector.discover(options);
    sources = sources.filter(s => !ignoreFilter.isIgnored(s.path, options.directory));
    return { engine, sources };
  }

  private async postProcess(
    findings: Finding[],
    options: ScanOptions,
    startTime: number,
    sourceSummaries: SourceSummary[],
    errors: SourceError[],
  ): Promise<ScanReport> {
    // Phase 2.6: Apply confidence adjuster (false positive filtering)
    let adjustedFindings = options.enableFilter !== false
      ? new ConfidenceAdjuster().adjust(findings)
      : findings;

    // Phase 2.6: Apply confidence minimum threshold
    if (options.confidenceMin !== undefined && options.confidenceMin > 0) {
      adjustedFindings = adjustedFindings.filter(f => f.confidence >= options.confidenceMin!);
    }

    // Phase 2.7: Apply severity map overrides from file
    if (options.severityMapPath) {
      try {
        const raw = await readFile(options.severityMapPath, 'utf8');
        const map = JSON.parse(raw) as Record<string, Severity>;
        adjustedFindings = adjustedFindings.map(f => {
          const override = map[f.type];
          return override !== undefined ? { ...f, severity: override } : f;
        });
      } catch {
        // severity map file not found or invalid — silently skip
      }
    }

    // Phase 2.8: Load and apply policy (only when explicitly requested)
    let policyEngine: PolicyEngine | null = null;
    if (options.policyPath || options.preset) {
      if (options.policyPath) {
        try {
          const raw = await readFile(options.policyPath, 'utf8');
          const config = JSON.parse(raw);
          if (options.preset) {
            config.preset = options.preset;
          }
          policyEngine = new PolicyEngine(config);
        } catch {
          policyEngine = new PolicyEngine({ preset: options.preset ?? 'balanced' });
        }
      } else {
        policyEngine = new PolicyEngine({ preset: options.preset! });
      }
      adjustedFindings = policyEngine.applyToFindings(adjustedFindings);
    }

    // Phase 2.9: Baseline — save or compare
    let baselineResult: ScanReport['baselineResult'] | undefined;
    if (options.saveBaseline) {
      await BaselineManager.save(options.directory, adjustedFindings);
    } else if (options.checkBaseline) {
      const baseline = await BaselineManager.load(options.directory);
      if (baseline) {
        const diff = BaselineManager.compare(baseline, adjustedFindings);
        baselineResult = {
          newCount: diff.newFindings.length,
          resolvedCount: diff.resolvedFindings.length,
          unchangedCount: diff.unchangedFindings.length,
          newFindings: diff.newFindings,
          resolvedFindings: diff.resolvedFindings,
          unchangedFindings: diff.unchangedFindings,
        };
      }
    }

    // Phase 3: Compute risk score
    const riskScore = computeRiskScore(adjustedFindings);

    // Detect CI environment and include in report metadata
    const ciEnvironment = detectCI() ?? undefined;

    return {
      version: VERSION,
      timestamp: new Date().toISOString(),
      riskScore,
      sourcesScanned: sourceSummaries.length,
      findings: adjustedFindings,
      sources: sourceSummaries,
      errors,
      scanDurationMs: Date.now() - startTime,
      policyFailed: policyEngine ? policyEngine.shouldFail(adjustedFindings) : undefined,
      baselineResult,
      ciEnvironment,
    };
  }

  async scan(options: ScanOptions): Promise<ScanReport> {
    const startTime = Date.now();
    const findings: Finding[] = [];
    const sourceSummaries: SourceSummary[] = [];
    const errors: SourceError[] = [];

    const { engine, sources } = await this.prepareScan(options);

    // Phase 2: Scan each source through detection engine
    for (const source of sources) {
      try {
        const sourceFindings: Finding[] = [];

        for await (const chunk of source.scan()) {
          const chunkFindings = await engine.detectAsync(chunk);
          sourceFindings.push(...chunkFindings);
        }

        findings.push(...sourceFindings);

        sourceSummaries.push({
          type: source.type,
          name: source.name,
          path: source.path,
          findingsCount: sourceFindings.length,
        });
      } catch (err) {
        // Error boundary: log and continue to next source
        errors.push({
          source: source.name,
          path: source.path,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return this.postProcess(findings, options, startTime, sourceSummaries, errors);
  }

  /**
   * v2 scan with extended options. Lazily initializes v2 infrastructure
   * (cache, bloom, entropy filter, priority queue, LLM) only when
   * corresponding options are present.
   */
  async scanV2(options: ScanOptionsV2): Promise<ScanReportV2> {
    const hasV2Options = options.llm || options.chromaPath || options.pineconeKey ||
      options.compliance || options.noSample === false || options.noCache === false ||
      options.timeout !== undefined;

    // If no v2 options, fast path through v1 scan (zero overhead)
    if (!hasV2Options) {
      const v1Report = await this.scan(options);
      return { ...v1Report, llmStatus: 'disabled' };
    }

    const startTime = Date.now();

    // v2 path — initialize performance infrastructure lazily
    const metrics: PerformanceMetrics = {
      cacheHitRate: 0,
      bloomDedupRate: 0,
      entropySkipRate: 0,
      llmBatchCount: 0,
      sampledFileCount: 0,
      totalFileCount: 0,
    };

    const { engine, sources: discoveredSources } = await this.prepareScan(options);

    // Phase 2A: Priority queue — sort sources by type weight + recency
    let sources = await prioritizeSources(discoveredSources);

    // Phase 2E: Apply timeout budget
    const timeoutMs = options.timeout !== undefined ? options.timeout * 1000 : Infinity;
    const { toScan } = applyTimeout(sources, timeoutMs, startTime);
    sources = toScan;

    // Phase 2B: Load cache
    const useCache = !options.noCache;
    const cachePath = options.cachePath ?? join(options.directory, '.amg', 'scan-cache.json');
    const cache = useCache ? await ScanCache.load(cachePath) : null;
    const strictCache = options.strictCache ?? false;

    // Phase 2D: Per-scan bloom filter (ephemeral)
    const bloom = new BloomFilter();

    const findings: Finding[] = [];
    const sourceSummaries: SourceSummary[] = [];
    const errors: SourceError[] = [];

    // Entropy skip tracking
    let totalEntropyLines = 0;
    let skippedEntropyLines = 0;

    for (const source of sources) {
      // Per-source timeout check
      if (options.timeout !== undefined && (Date.now() - startTime) >= timeoutMs) break;

      metrics.totalFileCount++;

      // Measure file size for sampling decision
      let fileSize = 0;
      try {
        const fileStat = await stat(source.path);
        fileSize = fileStat.size;
      } catch { /* not a filesystem file (e.g. git-commit) */ }

      // Phase 2C: Large file sampling — replace content with head+sample+tail
      let sampledText: string | null = null;
      if (!options.noSample && fileSize > 0 && isSampled(fileSize)) {
        try {
          sampledText = await sampleFile(source.path);
          if (sampledText !== null) metrics.sampledFileCount++;
        } catch { /* can't sample — fall through to normal scan */ }
      }

      // Phase 2B: Cache lookup (uses raw pre-adjuster findings)
      if (cache) {
        const cached = await cache.lookup(source.path, strictCache);
        if (cached !== null) {
          findings.push(...cached);
          sourceSummaries.push({
            type: source.type,
            name: source.name,
            path: source.path,
            findingsCount: cached.length,
          });
          continue;
        }
      }

      try {
        const sourceFindings: Finding[] = [];

        // Use sampled text as a single synthetic chunk when sampling is active,
        // otherwise fall through to the source's native async generator
        const chunkIterator: AsyncIterable<import('./types.js').TextChunk> = sampledText !== null
          ? (async function* () {
              yield {
                text: sampledText!,
                sourceFile: source.path,
                lineStart: 1,
                lineEnd: sampledText!.split('\n').length,
                metadata: { sampled: true },
              };
            })()
          : source.scan();

        for await (const chunk of chunkIterator) {
          // Phase 2D: Bloom filter dedup on chunk text (skip already-seen chunks)
          if (bloom.mightContain(chunk.text)) continue;
          bloom.add(chunk.text);

          // Track entropy skip rate (measure against original chunk)
          const filtered = entropyFilter(chunk);
          const { total, skipped } = countFilteredLines(chunk.text, filtered.text);
          totalEntropyLines += total;
          skippedEntropyLines += skipped;

          // Run detection once on the original chunk — entropy detection already
          // runs as Layer 3 inside DetectionEngine, so no separate filtered pass needed
          const chunkFindings = await engine.detectAsync(chunk);
          sourceFindings.push(...chunkFindings);
        }

        findings.push(...sourceFindings);

        // Phase 2B: Store raw findings in cache
        if (cache) {
          await cache.store(source.path, sourceFindings, strictCache);
        }

        sourceSummaries.push({
          type: source.type,
          name: source.name,
          path: source.path,
          findingsCount: sourceFindings.length,
        });
      } catch (err) {
        errors.push({
          source: source.name,
          path: source.path,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    // Phase 2B: Save cache
    if (cache) {
      try {
        await cache.save(cachePath);
      } catch { /* non-fatal */ }
    }

    // Populate performance metrics
    metrics.cacheHitRate = cache ? cache.hitRate : 0;
    metrics.bloomDedupRate = bloom.dedupRate;
    metrics.entropySkipRate = totalEntropyLines === 0 ? 0 : skippedEntropyLines / totalEntropyLines;

    // Vector deep audit — runs after normal sources, BEFORE postProcess()
    let vectorStoreProfiles: ScanReportV2['vectorStoreProfiles'];
    let inversionReports: ScanReportV2['inversionReports'];
    let vectorAnomalies: ScanReportV2['vectorAnomalies'];
    let probeResults: ScanReportV2['probeResults'];

    const vectorAdapters = await this.buildVectorAdapters(options);
    if (vectorAdapters.length > 0) {
      try {
        const { VectorScanner } = await import('./vector/scanner.js');
        const vs = this.resolveVectorStore(options);
        const vectorScanner = new VectorScanner(vectorAdapters, engine, {
          stages: vs.stages ?? [1, 2],
          strategy: this.buildScanStrategy(options),
          embeddingEndpoint: vs.embeddingEndpoint,
        });

        const vectorResult = await vectorScanner.scan();

        // Merge vector findings into the main findings array (before postProcess)
        findings.push(...vectorResult.findings);

        vectorStoreProfiles = vectorResult.profiles;
        inversionReports = vectorResult.inversionReports;
        vectorAnomalies = vectorResult.anomalies;
        probeResults = vectorResult.probeResults;

        for (const adapterErr of vectorResult.errors) {
          errors.push({
            source: `VectorScanner:${adapterErr.adapter}`,
            path: `${adapterErr.adapter}://`,
            error: adapterErr.error,
          });
        }
      } catch (err) {
        errors.push({
          source: 'VectorScanner',
          path: 'vector://',
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    // Shared post-processing (confidence adjuster, severity map, policy, baseline, risk score)
    const baseReport = await this.postProcess(findings, options, startTime, sourceSummaries, errors);

    // Phase 3: Cross-source correlation
    const correlationAnalyzer = new CrossSourceAnalyzerImpl();
    const correlationFindings = await correlationAnalyzer.correlate(baseReport.findings, sources);

    return {
      ...baseReport,
      scanDurationMs: Date.now() - startTime,
      performanceMetrics: metrics,
      llmStatus: options.llm ? 'unavailable' : 'disabled',
      complianceFindings: options.compliance ? mapFindings(baseReport.findings) : undefined,
      correlationFindings,
      vectorStoreProfiles,
      inversionReports,
      vectorAnomalies,
      probeResults,
    };
  }

  /** Merge legacy flat fields with the grouped vectorStore option. */
  private resolveVectorStore(options: ScanOptionsV2): VectorStoreOptions {
    const vs = options.vectorStore ?? {};
    return {
      pinecone: vs.pinecone ?? (options.pineconeKey && options.pineconeIndex
        ? { key: options.pineconeKey, index: options.pineconeIndex }
        : undefined),
      chroma: vs.chroma ?? (options.chromaPath ? { path: options.chromaPath } : undefined),
      pgvector: vs.pgvector ?? (options.pgvectorUrl && options.pgvectorTable
        ? {
            url: options.pgvectorUrl,
            table: options.pgvectorTable,
            embeddingCol: options.pgvectorEmbeddingCol,
            textCol: options.pgvectorTextCol,
          }
        : undefined),
      stages: vs.stages ?? options.vectorStages,
      strategy: vs.strategy ?? options.vectorStrategy,
      budget: vs.budget ?? options.vectorBudget,
      embeddingEndpoint: vs.embeddingEndpoint ?? options.embeddingEndpoint,
    };
  }

  private async buildVectorAdapters(options: ScanOptionsV2): Promise<import('./types.js').VectorStoreAdapter[]> {
    const { AdapterFactory } = await import('./vector/adapter.js');
    const vs = this.resolveVectorStore(options);
    const adapters: import('./types.js').VectorStoreAdapter[] = [];

    if (vs.chroma) {
      adapters.push(await AdapterFactory.create({ type: 'chroma', path: vs.chroma.path }));
    }
    if (vs.pinecone) {
      adapters.push(await AdapterFactory.create({ type: 'pinecone', key: vs.pinecone.key, index: vs.pinecone.index }));
    }
    if (vs.pgvector) {
      adapters.push(await AdapterFactory.create({
        type: 'pgvector',
        connectionString: vs.pgvector.url,
        table: vs.pgvector.table,
        embeddingColumn: vs.pgvector.embeddingCol,
        textColumn: vs.pgvector.textCol,
      }));
    }

    return adapters;
  }

  private buildScanStrategy(options: ScanOptionsV2): ScanStrategy {
    const vs = this.resolveVectorStore(options);
    const mode = (vs.strategy ?? 'layered') as ScanStrategy['mode'];

    const strategy: ScanStrategy = { mode };

    if (mode === 'layered') {
      strategy.layered = { percentage: 5 };
    } else if (mode === 'budget' || vs.budget) {
      strategy.mode = 'budget';
      strategy.budget = {
        maxTimeSeconds: vs.budget ?? 300,
        maxDocuments: 10000,
      };
    }

    return strategy;
  }
}
