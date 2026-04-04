import type { TextChunk, Finding, DetectorType } from '../types.js';
import { redact, extractContext } from './utils.js';

export function shannonEntropy(str: string): number {
  if (str.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const char of str) {
    freq.set(char, (freq.get(char) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Token extraction: splits text into candidate strings for entropy analysis.
 * Extracts both quoted strings and bare alphanumeric tokens.
 */
function extractTokens(text: string): Array<{ value: string; index: number; quoted: boolean }> {
  const tokens: Array<{ value: string; index: number; quoted: boolean }> = [];

  // Quoted strings: single or double quote, 20+ chars of base64/alphanumeric content
  const quotedRegex = /(['"])([\w+/=\-]{20,})\1/g;
  for (const match of text.matchAll(quotedRegex)) {
    tokens.push({
      value: match[2]!,
      index: match.index! + 1, // point to content, not the quote
      quoted: true,
    });
  }

  // Bare tokens: alphanumeric with optional +/=/-/_ chars, 20+ chars
  const bareRegex = /\b([a-zA-Z0-9+/=_\-]{20,})\b/g;
  for (const match of text.matchAll(bareRegex)) {
    // Skip if this range is already covered by a quoted token
    const alreadyCovered = tokens.some(
      t => t.quoted && match.index! >= t.index - 1 && match.index! <= t.index + t.value.length + 1,
    );
    if (!alreadyCovered) {
      tokens.push({
        value: match[1]!,
        index: match.index!,
        quoted: false,
      });
    }
  }

  return tokens;
}

const CONTEXT_WORDS = ['key', 'token', 'secret', 'password', 'auth', 'credential', 'api', 'passwd', 'pwd', 'pass'];

function hasContextWord(text: string, index: number, valueLength: number): boolean {
  const surroundStart = Math.max(0, index - 100);
  const surroundEnd = Math.min(text.length, index + valueLength + 100);
  const surrounding = text.slice(surroundStart, surroundEnd).toLowerCase();
  return CONTEXT_WORDS.some(word => surrounding.includes(word));
}

function isEnvAssignment(text: string, index: number): boolean {
  // Check if value appears in an env var assignment like VAR=value
  const lineStart = text.lastIndexOf('\n', index);
  const lineContent = text.slice(lineStart + 1, index + 80);
  return /^[A-Z_][A-Z0-9_]*\s*=/.test(lineContent);
}

export class EntropyDetector {
  private minLength = 20;
  private threshold = 4.5;

  detect(chunk: TextChunk, alreadyMatchedRanges: Array<[number, number]> = []): Finding[] {
    const findings: Finding[] = [];
    const tokens = extractTokens(chunk.text);

    for (const token of tokens) {
      if (token.value.length < this.minLength) continue;

      // Skip tokens already caught by regex detector
      const alreadyCaught = alreadyMatchedRanges.some(
        ([start, end]) => token.index >= start && token.index + token.value.length <= end + 5,
      );
      if (alreadyCaught) continue;

      const entropy = shannonEntropy(token.value);
      if (entropy <= this.threshold) continue;

      // Calculate line number and column within chunk
      const linesBeforeMatch = chunk.text.slice(0, token.index).split('\n').length - 1;
      const line = chunk.lineStart + linesBeforeMatch;
      const lastNewline = chunk.text.lastIndexOf('\n', token.index);
      const column = token.index - (lastNewline === -1 ? 0 : lastNewline + 1);

      // Confidence boosting: quoted strings, near context words, env assignments
      let confidence = 0.5;
      if (token.quoted) confidence = Math.min(1.0, confidence + 0.15);
      if (hasContextWord(chunk.text, token.index, token.value.length)) {
        confidence = Math.min(1.0, confidence + 0.2);
      }
      if (isEnvAssignment(chunk.text, token.index)) {
        confidence = Math.min(1.0, confidence + 0.1);
      }

      findings.push({
        id: crypto.randomUUID(),
        severity: 'medium',
        type: 'high_entropy_string',
        detector: 'regex' as DetectorType,
        pattern: 'entropy.high_entropy_string',
        source: chunk.sourceFile,
        line,
        column,
        rawValue: token.value,
        redactedValue: redact(token.value),
        context: extractContext(chunk.text, token.index, token.value.length),
        confidence,
        recommendation: 'High entropy string detected — possible secret or key. Review and rotate if sensitive.',
        // metadata available via the chunk reference but Finding has no metadata field;
        // entropy is surfaced in the finding type label
      });
    }

    return findings;
  }
}
