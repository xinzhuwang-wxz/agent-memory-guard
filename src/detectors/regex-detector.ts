import type { TextChunk, Finding, DetectorType, DetectionPattern } from '../types.js';
import { allPatterns } from './patterns/index.js';
import { redact, extractContext } from './utils.js';

export class RegexDetector {
  private patterns: DetectionPattern[];
  private compiledRegexes: RegExp[];

  constructor(extraPatterns?: DetectionPattern[]) {
    this.patterns = extraPatterns && extraPatterns.length > 0
      ? [...allPatterns, ...extraPatterns]
      : allPatterns;
    // Pre-compile all regexes with the 'g' flag once at construction time
    this.compiledRegexes = this.patterns.map(p => {
      const flags = p.regex.flags.includes('g') ? p.regex.flags : p.regex.flags + 'g';
      return new RegExp(p.regex.source, flags);
    });
  }

  detect(chunk: TextChunk): Finding[] {
    const findings: Finding[] = [];

    for (let i = 0; i < this.patterns.length; i++) {
      const pattern = this.patterns[i]!;
      const regex = this.compiledRegexes[i]!;
      // Reset lastIndex so matchAll starts from the beginning of each chunk
      regex.lastIndex = 0;

      for (const match of chunk.text.matchAll(regex)) {
        const value = match[0];
        const index = match.index ?? 0;

        // Run validator if present (e.g., Luhn check for credit cards)
        if (pattern.validator && !pattern.validator(value)) continue;

        // Calculate line number within chunk
        const linesBeforeMatch = chunk.text.slice(0, index).split('\n').length - 1;
        const line = chunk.lineStart + linesBeforeMatch;

        // Calculate column (0-based, relative to the line)
        const lastNewline = chunk.text.lastIndexOf('\n', index);
        const column = index - (lastNewline === -1 ? 0 : lastNewline + 1);

        // Context word boosting: scan 100 chars before and after the match
        let confidence = pattern.confidence;
        if (pattern.contextWords) {
          const surroundStart = Math.max(0, index - 100);
          const surroundEnd = Math.min(chunk.text.length, index + value.length + 100);
          const surrounding = chunk.text.slice(surroundStart, surroundEnd).toLowerCase();
          for (const word of pattern.contextWords) {
            if (surrounding.includes(word.toLowerCase())) {
              confidence = Math.min(1.0, confidence + 0.15);
              break;
            }
          }
        }

        findings.push({
          id: crypto.randomUUID(),
          severity: pattern.severity,
          type: pattern.type,
          detector: 'regex' as DetectorType,
          pattern: pattern.id,
          source: chunk.sourceFile,
          line,
          column,
          rawValue: value,
          redactedValue: redact(value),
          context: extractContext(chunk.text, index, value.length),
          confidence,
          recommendation: pattern.recommendation,
        });
      }
    }

    return findings;
  }
}
