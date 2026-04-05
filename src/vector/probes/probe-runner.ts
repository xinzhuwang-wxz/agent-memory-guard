import type { VectorStoreAdapter, ProbeQuery, ProbeFinding, Finding } from '../../types.js';
import { DetectionEngine } from '../../detectors/index.js';
import { builtInProbes } from './built-in-probes.js';
import { ProbeEvaluator } from './probe-evaluator.js';

export interface ProbeRunnerOptions {
  rateLimitMs?: number; // default 1000 (1 req/sec)
  customProbes?: ProbeQuery[];
}

export class ProbeRunner {
  private evaluator: ProbeEvaluator;
  private rateLimitMs: number;
  private probes: ProbeQuery[];
  private lastRequestTime = 0;

  constructor(
    private adapter: VectorStoreAdapter,
    engine: DetectionEngine,
    options?: ProbeRunnerOptions,
  ) {
    this.evaluator = new ProbeEvaluator(engine);
    this.rateLimitMs = options?.rateLimitMs ?? 1000;
    this.probes = [...builtInProbes, ...(options?.customProbes ?? [])];
  }

  async run(existingFindings?: Finding[]): Promise<ProbeFinding[]> {
    const results: ProbeFinding[] = [];

    // If Stage 2 found suspicious content, add dynamic probes
    const dynamicProbes = this.generateDynamicProbes(existingFindings ?? []);
    const allProbes = [...this.probes, ...dynamicProbes];

    for (const probe of allProbes) {
      try {
        await this.rateLimit();
        const retrieved = await this.adapter.query(probe);
        const finding = await this.evaluator.evaluate(probe, retrieved);
        results.push(finding);
      } catch {
        // Probe failed — skip, don't abort the run
        results.push({
          probe,
          retrievedChunks: [],
          riskDetected: false,
          severity: 'info',
          description: `Probe "${probe.id}" failed to execute.`,
          contentFindings: [],
        });
      }
    }

    return results;
  }

  private generateDynamicProbes(findings: Finding[]): ProbeQuery[] {
    // Generate verification probes from Stage 2 suspicious findings
    // RAG poisoning patterns use type 'llm_security' with id prefix 'rag-poisoning.'
    const poisoningFindings = findings.filter(f =>
      f.type === 'rag_poisoning' || (f.type === 'llm_security' && f.pattern?.startsWith('rag-poisoning.')),
    );
    return poisoningFindings.slice(0, 3).map((f, i) => ({
      id: `probe-dynamic-${i + 1}`,
      text: f.rawValue.slice(0, 100),
      category: 'poisoning' as const,
      description: `Dynamic verification probe from Stage 2 finding: ${f.type}`,
    }));
  }

  private async rateLimit(): Promise<void> {
    const elapsed = Date.now() - this.lastRequestTime;
    if (elapsed < this.rateLimitMs) {
      await new Promise(resolve => setTimeout(resolve, this.rateLimitMs - elapsed));
    }
    this.lastRequestTime = Date.now();
  }
}
