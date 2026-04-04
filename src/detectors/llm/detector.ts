import type { TextChunk, Finding, DetectorType } from '../../types.js';
import type { LLMProvider } from './provider.js';
import { allPatterns } from '../patterns/index.js';

/** Pre-redact known sensitive patterns before sending text to LLM */
function preRedactForLLM(text: string): string {
  let redacted = text;
  for (const pattern of allPatterns) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags.includes('g') ? pattern.regex.flags : pattern.regex.flags + 'g');
    redacted = redacted.replace(regex, `[REDACTED_${pattern.type.toUpperCase()}]`);
  }
  return redacted;
}

const SEMANTIC_DETECTION_PROMPT = `You are a security analyst. Analyze this text from an AI agent's memory for sensitive information that regex patterns cannot detect.

Look for:
- Business strategy info (revenue, acquisitions, layoffs, competitive analysis)
- Medical/health information
- Political opinions or religious beliefs
- Immigration status
- Financial hardship
- Confidential project names or internal codenames

Text:
"""
{TEXT}
"""

Respond with JSON array of findings (empty array if nothing found):
[{"type": "business_strategy|medical_info|political_opinion|religious_belief|immigration_status|financial_hardship|confidential_project", "value": "the sensitive text", "severity": "high|medium", "reason": "why this is sensitive"}]`;

const VALIDATION_PROMPT = `You are a security analyst reviewing potential sensitive data findings. For each finding, determine if it's a TRUE positive (real sensitive data) or FALSE positive (example, placeholder, documentation).

Findings:
{FINDINGS}

Context around each finding is provided. Respond with JSON array:
[{"id": "{finding_id}", "verdict": "true_positive|false_positive", "reason": "brief explanation"}]`;

export class LLMDetector {
  private maxBatches: number;

  constructor(private provider: LLMProvider, maxBatches: number = 100) {
    this.maxBatches = maxBatches;
  }

  /** Role 1: Semantic detection — find what regex can't */
  async detectSemantic(chunks: TextChunk[]): Promise<Finding[]> {
    const findings: Finding[] = [];
    const batchSize = 10;
    let batchCount = 0;

    for (let i = 0; i < chunks.length && batchCount < this.maxBatches; i += batchSize) {
      batchCount++;
      const batch = chunks.slice(i, i + batchSize);
      const combined = batch.map(c => preRedactForLLM(c.text)).join('\n---\n');
      const prompt = SEMANTIC_DETECTION_PROMPT.replace('{TEXT}', combined.slice(0, 4000));

      try {
        const response = await this.provider.complete(prompt);
        const parsed = JSON.parse(response.match(/\[[\s\S]*\]/)?.[0] ?? '[]') as Array<{
          type: string; value: string; severity: string; reason: string;
        }>;

        for (const item of parsed) {
          findings.push({
            id: crypto.randomUUID(),
            severity: item.severity === 'high' ? 'high' : 'medium',
            type: item.type,
            detector: 'semantic' as DetectorType,
            source: batch[0]?.sourceFile ?? 'unknown',
            line: 1,
            column: 0,
            rawValue: item.value.slice(0, 100),
            redactedValue: `[SEMANTIC: ${item.type}]`,
            context: item.reason,
            confidence: 0.7,
            recommendation: `LLM detected ${item.type}: ${item.reason}. Review and remove if confirmed.`,
          });
        }
      } catch {
        // LLM call failed — skip this batch
      }
    }

    return findings;
  }

  /** Role 2: Validate existing findings — reduce false positives */
  async validateFindings(findings: Finding[]): Promise<Finding[]> {
    if (findings.length === 0) return findings;

    // Only validate ambiguous findings (confidence 0.3-0.8)
    const ambiguous = findings.filter(f => f.confidence >= 0.3 && f.confidence <= 0.8);
    const certain = findings.filter(f => f.confidence < 0.3 || f.confidence > 0.8);

    if (ambiguous.length === 0) return findings;

    const batchSize = 20;
    const validated = [...certain];

    for (let i = 0; i < ambiguous.length; i += batchSize) {
      const batch = ambiguous.slice(i, i + batchSize);
      const findingsText = batch.map(f =>
        `ID: ${f.id}\nType: ${f.type}\nValue: ${f.redactedValue}\nContext: ${f.context}`
      ).join('\n\n');

      const prompt = VALIDATION_PROMPT.replace('{FINDINGS}', findingsText);

      try {
        const response = await this.provider.complete(prompt);
        const verdicts = JSON.parse(response.match(/\[[\s\S]*\]/)?.[0] ?? '[]') as Array<{
          id: string; verdict: string;
        }>;

        const verdictMap = new Map(verdicts.map(v => [v.id, v.verdict]));

        for (const f of batch) {
          const verdict = verdictMap.get(f.id);
          if (verdict === 'false_positive') {
            validated.push({ ...f, confidence: Math.max(0, f.confidence - 0.3), severity: 'info' });
          } else if (verdict === 'true_positive') {
            validated.push({ ...f, confidence: Math.min(1, f.confidence + 0.2) });
          } else {
            validated.push(f); // unchanged
          }
        }
      } catch {
        // LLM failed — keep original findings
        validated.push(...batch);
      }
    }

    return validated;
  }
}
