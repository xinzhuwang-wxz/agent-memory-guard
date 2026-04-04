import type { TextChunk, Finding, DetectionPattern } from '../types.js';
import { RegexDetector } from './regex-detector.js';
import { NerDetector } from './ner-detector.js';
import { EntropyDetector } from './entropy-detector.js';
import { MemoryScopeDetector } from './memory-scope.js';
import type { LLMProvider } from './llm/provider.js';
import { LLMDetector } from './llm/detector.js';

export { RegexDetector } from './regex-detector.js';
export { NerDetector } from './ner-detector.js';
export { EntropyDetector, shannonEntropy } from './entropy-detector.js';
export { allPatterns, piiPatterns, secretPatterns, sensitivePatterns } from './patterns/index.js';
export { redact, luhnCheck, extractContext, SEVERITY_WEIGHTS } from './utils.js';
export { ToolRiskClassifier } from './tool-risk.js';
export type { ToolRiskProfile } from './tool-risk.js';
export { LLMDetector } from './llm/detector.js';
export { LLMBatcher } from './llm/batcher.js';
export { OllamaProvider } from './llm/ollama-provider.js';
export { ApiProvider } from './llm/api-provider.js';
export type { LLMProvider } from './llm/provider.js';

export class DetectionEngine {
  private regexDetector: RegexDetector;
  private nerDetector = new NerDetector();
  private entropyDetector = new EntropyDetector();
  private memoryScopeDetector = new MemoryScopeDetector();
  private nerEnabled = true;
  private llmDetector: LLMDetector | null = null;

  constructor(options?: { enableNer?: boolean; extraPatterns?: DetectionPattern[]; llmProvider?: LLMProvider }) {
    this.nerEnabled = options?.enableNer ?? true;
    this.regexDetector = new RegexDetector(options?.extraPatterns);
    if (options?.llmProvider) {
      this.llmDetector = new LLMDetector(options.llmProvider);
    }
  }

  detect(chunk: TextChunk): Finding[] {
    // Pre-computed findings (e.g. from tool-risk classification) stored in metadata
    const precomputed = Array.isArray(chunk.metadata['toolRiskFindings'])
      ? (chunk.metadata['toolRiskFindings'] as Finding[])
      : [];

    // Layer 1: Regex (always runs)
    const regexFindings = this.regexDetector.detect(chunk);

    // Layer 2: NER (cascading — only when regex found nothing)
    let nerFindings: Finding[] = [];
    if (this.nerEnabled && regexFindings.length === 0) {
      nerFindings = this.nerDetector.detect(chunk);
    }

    // Layer 3: Entropy (runs after regex, catches what regex missed)
    // Pass regex match ranges so entropy detector skips already-flagged tokens
    const regexRanges: Array<[number, number]> = regexFindings.map(f => {
      const matchStart = f.column;
      return [matchStart, matchStart + f.rawValue.length] as [number, number];
    });
    const entropyFindings = this.entropyDetector.detect(chunk, regexRanges);

    let allFindings = [...precomputed, ...regexFindings, ...nerFindings, ...entropyFindings];

    // Layer 4: Memory scope adjustment (if chunk has memory type metadata)
    if (chunk.metadata['type']) {
      allFindings = this.memoryScopeDetector.adjustFindings(chunk, allFindings);
    }

    return allFindings;
  }

  /**
   * v2 async detection. Runs sync detection layers 1-4, then optionally:
   * - Layer 5: LLM semantic detection (when LLM provider configured)
   * - Layer 6: LLM validation/confidence adjustment (when LLM provider configured)
   */
  async detectAsync(chunk: TextChunk): Promise<Finding[]> {
    // Layer 1-4: sync detection (regex, NER, entropy, memory scope)
    const syncFindings = this.detect(chunk);

    if (!this.llmDetector) {
      return syncFindings;
    }

    // Layer 5: LLM semantic detection — finds what regex can't
    const semanticFindings = await this.llmDetector.detectSemantic([chunk]);

    // Merge semantic findings with sync findings
    const merged = [...syncFindings, ...semanticFindings];

    // Layer 6: LLM validation — reduce false positives on ambiguous findings
    const validated = await this.llmDetector.validateFindings(merged);

    return validated;
  }
}
