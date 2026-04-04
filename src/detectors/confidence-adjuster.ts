import type { Finding, Severity } from '../types.js';

// Domains that indicate placeholder/example data
const EXAMPLE_DOMAINS = ['example.com', 'test.com', 'sample.com', 'placeholder.com', 'example.org', 'example.net'];

// Keywords in API keys that indicate fake/example data
const PLACEHOLDER_KEY_PATTERNS = /xxx|fake|test|example|placeholder|sample/i;

// File path segments that indicate test/fixture files
const TEST_FILE_PATTERNS = /test|fixture|mock|example|sample|spec/i;

// Demotion threshold: findings with confidence below this become 'info'
const DEMOTION_THRESHOLD = 0.3;

export class ConfidenceAdjuster {
  adjust(findings: Finding[]): Finding[] {
    let adjusted = [...findings];

    // 1. Example/placeholder detection
    adjusted = adjusted.map(f => this.checkPlaceholder(f));

    // 2. Test file detection
    adjusted = adjusted.map(f => this.checkTestFile(f));

    // 3. Code block detection (check if context contains fenced code block markers)
    adjusted = adjusted.map(f => this.checkCodeBlock(f));

    // 4. Overlap boosting: findings at same location from different detectors
    adjusted = this.boostOverlapping(adjusted);

    // 5. Duplicate suppression: same rawValue found in multiple locations
    adjusted = this.deduplicateFindings(adjusted);

    // 6. Inline ignore: remove findings where the source line has amg-ignore
    adjusted = adjusted.filter(f => !this.hasInlineIgnore(f));

    // 7. Demotion threshold: findings with confidence < 0.3 become 'info'
    adjusted = adjusted.map(f =>
      f.confidence < DEMOTION_THRESHOLD ? { ...f, severity: 'info' as Severity } : f,
    );

    return adjusted;
  }

  private checkPlaceholder(f: Finding): Finding {
    let reduction = 0;

    // Email with example domain — strong reduction since these are always placeholders
    if (f.type === 'email') {
      const domain = f.rawValue.split('@')[1]?.toLowerCase() ?? '';
      if (EXAMPLE_DOMAINS.some(d => domain === d || domain.endsWith('.' + d))) {
        reduction += 0.7;
      }
    }

    // SSN starting with 000 or 999
    if (f.type === 'ssn') {
      const digits = f.rawValue.replace(/\D/g, '');
      if (digits.startsWith('000') || digits.startsWith('999')) {
        reduction += 0.4;
      }
    }

    // API keys / secrets containing placeholder keywords
    if (
      f.type === 'api_key' ||
      f.type === 'aws_access_key' ||
      f.type === 'aws_secret_key' ||
      f.type === 'openai_key' ||
      f.type === 'anthropic_key' ||
      f.type === 'github_token' ||
      f.type === 'stripe_key' ||
      f.type === 'google_api_key' ||
      f.type === 'slack_token' ||
      f.type === 'npm_token' ||
      f.type === 'generic_secret' ||
      f.type === 'bearer_token' ||
      f.type === 'connection_string'
    ) {
      if (PLACEHOLDER_KEY_PATTERNS.test(f.rawValue)) {
        reduction += 0.4;
      }
    }

    if (reduction === 0) return f;
    return { ...f, confidence: Math.max(0, f.confidence - reduction) };
  }

  private checkTestFile(f: Finding): Finding {
    // Normalize path separators and check each path segment
    const segments = f.source.replace(/\\/g, '/').split('/');
    const isTestFile = segments.some(seg => TEST_FILE_PATTERNS.test(seg));
    if (!isTestFile) return f;
    return { ...f, confidence: Math.max(0, f.confidence - 0.3) };
  }

  private checkCodeBlock(f: Finding): Finding {
    // Check if context contains backtick fences indicating markdown code blocks
    if (!f.context) return f;
    const hasCodeFence = f.context.includes('```');
    if (!hasCodeFence) return f;
    return { ...f, confidence: Math.max(0, f.confidence - 0.2) };
  }

  private boostOverlapping(findings: Finding[]): Finding[] {
    // Group findings by source+line+column
    const locationMap = new Map<string, Finding[]>();
    for (const f of findings) {
      const key = `${f.source}:${f.line}:${f.column}`;
      const group = locationMap.get(key) ?? [];
      group.push(f);
      locationMap.set(key, group);
    }

    return findings.map(f => {
      const key = `${f.source}:${f.line}:${f.column}`;
      const group = locationMap.get(key) ?? [];
      // Multiple findings at same location from different detectors
      if (group.length > 1) {
        const uniqueDetectors = new Set(group.map(g => g.detector));
        if (uniqueDetectors.size > 1) {
          return { ...f, confidence: Math.min(1, f.confidence + 0.15) };
        }
      }
      return f;
    });
  }

  private deduplicateFindings(findings: Finding[]): Finding[] {
    // Count occurrences per rawValue first
    const counts = new Map<string, number>();
    for (const f of findings) {
      counts.set(f.rawValue, (counts.get(f.rawValue) ?? 0) + 1);
    }

    const seen = new Map<string, boolean>();
    return findings.map(f => {
      const count = counts.get(f.rawValue) ?? 1;
      if (seen.has(f.rawValue)) {
        // Mark duplicate as 'info' severity
        return { ...f, severity: 'info' as Severity };
      }
      seen.set(f.rawValue, true);
      // Annotate the first occurrence with the total count
      return count > 1 ? { ...f, occurrenceCount: count } : f;
    });
  }

  private hasInlineIgnore(f: Finding): boolean {
    if (!f.context) return false;
    return f.context.includes('# amg-ignore') || f.context.includes('// amg-ignore');
  }
}
