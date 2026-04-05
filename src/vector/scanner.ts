import type {
  VectorStoreAdapter,
  VectorScanOptions,
  VectorScanResult,
  StoreRiskProfile,
  Finding,
  InversionReport,
  AnomalyFinding,
  ProbeFinding,
} from '../types.js';
import { DetectionEngine } from '../detectors/index.js';
import { profileStore } from './risk-profiler.js';
import { AnomalyDetector } from './anomaly-detector.js';
import { InversionVerifier } from './inversion/verifier.js';
import { ProbeRunner } from './probes/probe-runner.js';
import { createConverters } from './converters.js';

export interface VectorScannerOptions extends VectorScanOptions {
  embeddingEndpoint?: string;
  probeRateLimitMs?: number;
}

export class VectorScanner {
  constructor(
    private adapters: VectorStoreAdapter[],
    private detectionEngine: DetectionEngine,
    private options: VectorScannerOptions,
  ) {}

  async scan(): Promise<VectorScanResult> {
    const converters = createConverters();
    const profiles: StoreRiskProfile[] = [];
    const findings: Finding[] = [];
    const inversionReports: InversionReport[] = [];
    const anomalies: AnomalyFinding[] = [];
    const probeResults: ProbeFinding[] = [];
    const errors: Array<{ adapter: string; error: string }> = [];

    for (const adapter of this.adapters) {
      try {
        await adapter.connect();

        // Stage 1: metadata profiling
        const profile = await this.profileStore(adapter);
        profiles.push(profile);

        // Stage 2: content scan + anomaly detection
        if (this.options.stages.includes(2)) {
          const [stageFindings, stageAnomalies] = await this.scanContent(adapter);
          findings.push(...stageFindings);
          anomalies.push(...stageAnomalies);

          for (const anomaly of stageAnomalies) {
            findings.push(converters.anomalyToFinding(anomaly, `${adapter.type}://anomaly`));
          }
        }

        // Stage 3: active retrieval probing (optional)
        if (this.options.stages.includes(3)) {
          const probes = await this.probeRetrieval(adapter, findings);
          probeResults.push(...probes);

          for (const probeResult of probes) {
            findings.push(...converters.probeToFindings(probeResult, `${adapter.type}://probe`));
          }
        }

        // Stage 4: embedding inversion verification (optional, high-risk only)
        if (this.options.stages.includes(4) && profile.inversionRisk !== 'low') {
          const report = await this.verifyInversion(adapter);
          inversionReports.push(report);

          for (const match of report.matches) {
            findings.push(converters.inversionMatchToFinding(match, `${adapter.type}://inversion`));
          }
        }
      } catch (err) {
        errors.push({
          adapter: adapter.type,
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        try {
          await adapter.close();
        } catch {
          // Close failure is non-fatal
        }
      }
    }

    return { profiles, findings, probeResults, inversionReports, anomalies, errors };
  }

  private async profileStore(adapter: VectorStoreAdapter): Promise<StoreRiskProfile> {
    const metadata = await adapter.getMetadata();

    let rlsPolicies: string[] | undefined;
    if (adapter.type === 'pgvector' && 'getRlsPolicies' in adapter) {
      try {
        rlsPolicies = await (adapter as { getRlsPolicies(): Promise<string[]> }).getRlsPolicies();
      } catch {
        // RLS check failed — skip
      }
    }

    return profileStore(metadata, { rlsPolicies });
  }

  private async scanContent(
    adapter: VectorStoreAdapter,
  ): Promise<[Finding[], AnomalyFinding[]]> {
    const findings: Finding[] = [];
    const anomalyDetector = new AnomalyDetector();

    for await (const chunk of adapter.scanDocuments(this.options.strategy)) {
      const chunkFindings = await this.detectionEngine.detectAsync(chunk);
      findings.push(...chunkFindings);
      anomalyDetector.ingest(chunk);
    }

    const anomalies = anomalyDetector.analyze();
    return [findings, anomalies];
  }

  private async verifyInversion(adapter: VectorStoreAdapter): Promise<InversionReport> {
    const verifier = new InversionVerifier(adapter, {
      embeddingEndpoint: this.options.embeddingEndpoint,
    });
    return verifier.verify();
  }

  private async probeRetrieval(
    adapter: VectorStoreAdapter,
    existingFindings: Finding[],
  ): Promise<ProbeFinding[]> {
    const runner = new ProbeRunner(adapter, this.detectionEngine, {
      rateLimitMs: this.options.probeRateLimitMs,
    });
    return runner.run(existingFindings);
  }
}
