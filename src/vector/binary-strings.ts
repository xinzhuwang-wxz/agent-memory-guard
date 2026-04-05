/**
 * Extract sequences of printable text from binary/mixed content.
 * Used for fallback text extraction when structured DB access is unavailable.
 */
export function extractReadableStrings(binary: string): string[] {
  const strings: string[] = [];
  const regex = /[\x20-\x7E\u00A0-\uFFFF]{20,}/g;
  let match;
  while ((match = regex.exec(binary)) !== null) {
    const s = match[0].trim();
    if (s.includes('sqlite_') || s.includes('CREATE TABLE') || s.includes('CREATE INDEX')) continue;
    if (s.length > 20 && s.length < 10000) {
      strings.push(s);
    }
  }
  return strings;
}
