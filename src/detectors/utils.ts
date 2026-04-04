/** Redact a sensitive value for display: sk-ant-abc123xyz → sk-ant-****...****  */
export function redact(value: string): string {
  if (value.length <= 8) return '****';
  const prefix = value.slice(0, 4);
  const suffix = value.slice(-4);
  return `${prefix}****...${suffix}`;
}

/** Core Luhn checksum — no length validation */
function luhnCore(digits: string): boolean {
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i]!, 10);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

/** Luhn algorithm for credit card validation */
export function luhnCheck(num: string): boolean {
  const digits = num.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  return luhnCore(digits);
}

/** Extract surrounding context lines with the matched value redacted */
export function extractContext(text: string, matchIndex: number, matchLength: number = 0): string {
  const start = Math.max(0, matchIndex - 40);
  const end = Math.min(text.length, matchIndex + Math.max(matchLength, 0) + 40);
  let ctx = text.slice(start, end).replace(/\n/g, ' ');
  // Redact the matched value within context
  if (matchLength > 0) {
    const matchStart = matchIndex - start;
    const before = ctx.slice(0, matchStart);
    const after = ctx.slice(matchStart + matchLength);
    ctx = before + '[REDACTED]' + after;
  }
  if (start > 0) ctx = '...' + ctx;
  if (end < text.length) ctx = ctx + '...';
  return ctx;
}

// Re-export from constants for backwards compatibility with public API
export { SEVERITY_WEIGHTS } from '../constants.js';

/**
 * IBAN checksum validation (ISO 13616).
 * Moves first 4 chars to end, converts letters to numbers, checks mod 97 === 1.
 */
export function ibanCheck(raw: string): boolean {
  const iban = raw.replace(/[\s\-]/g, '').toUpperCase();
  if (iban.length < 15 || iban.length > 34) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  const numeric = rearranged
    .split('')
    .map(c => {
      const code = c.charCodeAt(0);
      return code >= 65 ? String(code - 55) : c;
    })
    .join('');
  // BigInt mod 97
  let remainder = 0;
  for (const ch of numeric) {
    remainder = (remainder * 10 + parseInt(ch, 10)) % 97;
  }
  return remainder === 1;
}

/**
 * Australian Tax File Number checksum (mod 11 with weights 1,4,3,7,5,8,6,9,10).
 */
export function auTfnCheck(raw: string): boolean {
  const digits = raw.replace(/\s/g, '');
  if (!/^\d{8,9}$/.test(digits)) return false;
  const weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
  // TFN is 9 digits; 8-digit legacy format not checksummed here
  if (digits.length !== 9) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    sum += parseInt(digits[i]!, 10) * weights[i]!;
  }
  return sum % 11 === 0;
}

/** Canadian SIN validation (Luhn algorithm, 9 digits). */
export function casinCheck(raw: string): boolean {
  const digits = raw.replace(/[\s\-]/g, '');
  if (!/^\d{9}$/.test(digits)) return false;
  return luhnCore(digits);
}

/**
 * Brazilian CPF checksum validation.
 * Two check digits computed via weighted mod 11.
 */
export function cpfCheck(raw: string): boolean {
  const digits = raw.replace(/[\.\-\s]/g, '');
  if (!/^\d{11}$/.test(digits)) return false;
  // Reject all-same-digit CPFs (e.g. 111.111.111-11)
  if (/^(\d)\1{10}$/.test(digits)) return false;
  const d = digits.split('').map(Number);
  // First check digit
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += d[i]! * (10 - i);
  let r = (sum * 10) % 11;
  if (r === 10 || r === 11) r = 0;
  if (r !== d[9]) return false;
  // Second check digit
  sum = 0;
  for (let i = 0; i < 10; i++) sum += d[i]! * (11 - i);
  r = (sum * 10) % 11;
  if (r === 10 || r === 11) r = 0;
  return r === d[10];
}

/**
 * German Steueridentifikationsnummer checksum (ISO 7064 Mod 11, 10 variant).
 */
export function deTaxIdCheck(raw: string): boolean {
  const digits = raw.replace(/\s/g, '');
  if (!/^\d{11}$/.test(digits)) return false;
  if (digits[0] === '0') return false;
  const d = digits.split('').map(Number);
  // First 10 digits must not all be the same
  if (new Set(d.slice(0, 10)).size === 1) return false;
  let product = 10;
  for (let i = 0; i < 10; i++) {
    let total = (d[i]! + product) % 10;
    if (total === 0) total = 10;
    product = (total * 2) % 11;
  }
  let check = 11 - product;
  if (check === 10) check = 0;
  return check === d[10];
}

/**
 * US National Provider Identifier (NPI) Luhn validation.
 * Prepend "80840" to the 10-digit NPI, then Luhn-check.
 */
export function npiCheck(raw: string): boolean {
  const digits = raw.replace(/\s/g, '');
  if (!/^\d{10}$/.test(digits)) return false;
  return luhnCheck('80840' + digits);
}

/**
 * VIN check digit validation (position 9, using specified weights and transliteration).
 */
export function vinCheck(raw: string): boolean {
  const vin = raw.toUpperCase();
  if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(vin)) return false;
  const transliterate: Record<string, number> = {
    A: 1, B: 2, C: 3, D: 4, E: 5, F: 6, G: 7, H: 8,
    J: 1, K: 2, L: 3, M: 4, N: 5,      P: 7,      R: 9,
    S: 2, T: 3, U: 4, V: 5, W: 6, X: 7, Y: 8, Z: 9,
    '0': 0, '1': 1, '2': 2, '3': 3, '4': 4,
    '5': 5, '6': 6, '7': 7, '8': 8, '9': 9,
  };
  const weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    const val = transliterate[vin[i]!];
    if (val === undefined) return false;
    sum += val * weights[i]!;
  }
  const remainder = sum % 11;
  const checkChar = remainder === 10 ? 'X' : String(remainder);
  return vin[8] === checkChar;
}
