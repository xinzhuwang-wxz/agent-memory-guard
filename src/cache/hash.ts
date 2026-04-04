import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';

const FINGERPRINT_BYTES = 256;

/**
 * Compute a SHA-256 fingerprint of the first N bytes of a file.
 * Used for strict-cache content verification.
 */
export async function fingerprintFile(filePath: string, byteCount: number = FINGERPRINT_BYTES): Promise<string> {
  const fd = await readFile(filePath);
  const slice = fd.subarray(0, byteCount);
  return createHash('sha256').update(slice).digest('hex');
}

/**
 * Compute a SHA-256 hash of an arbitrary buffer slice.
 */
export function hashBuffer(buf: Buffer, start = 0, end?: number): string {
  const slice = end !== undefined ? buf.subarray(start, end) : buf.subarray(start);
  return createHash('sha256').update(slice).digest('hex');
}
