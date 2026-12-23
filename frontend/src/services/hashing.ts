// Real SHA-256 cryptographic hashing via Web Crypto API (SubtleCrypto)

export interface HashResult {
  digestHex: string;
  inputKind: 'text' | 'file';
  inputLabel: string;
  byteLength: number;
  durationMs: number;
  computedAt: string;
}

function assertSubtleCrypto(): SubtleCrypto {
  if (typeof window === 'undefined' || !window.crypto || !window.crypto.subtle) {
    throw new Error(
      'Web Crypto API (SubtleCrypto) is unavailable in this browser context. Run over HTTPS or localhost.'
    );
  }
  return window.crypto.subtle;
}

function bufferToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function sha256Text(text: string): Promise<HashResult> {
  const subtle = assertSubtleCrypto();
  const start = performance.now();
  const encoded = new TextEncoder().encode(text);
  const digest = await subtle.digest('SHA-256', encoded);
  return {
    digestHex: bufferToHex(digest),
    inputKind: 'text',
    inputLabel: `Text input (${text.length} chars)`,
    byteLength: encoded.byteLength,
    durationMs: Number((performance.now() - start).toFixed(2)),
    computedAt: new Date().toISOString(),
  };
}

export async function sha256File(file: File): Promise<HashResult> {
  const subtle = assertSubtleCrypto();
  if (file.size > 250 * 1024 * 1024) {
    throw new Error('File exceeds the 250 MB in-browser ArrayBuffer safety limit.');
  }
  const start = performance.now();
  const buffer = await file.arrayBuffer();
  const digest = await subtle.digest('SHA-256', buffer);
  return {
    digestHex: bufferToHex(digest),
    inputKind: 'file',
    inputLabel: file.name,
    byteLength: file.size,
    durationMs: Number((performance.now() - start).toFixed(2)),
    computedAt: new Date().toISOString(),
  };
}

export function isValidSha256Hex(value: string): boolean {
  return /^[a-fA-F0-9]{64}$/.test(value.trim());
}

export function compareSha256Hashes(hashA: string, hashB: string): {
  valid: boolean;
  match: boolean;
  error?: string;
} {
  const a = hashA.trim().toLowerCase();
  const b = hashB.trim().toLowerCase();
  if (!a || !b) {
    return { valid: false, match: false, error: 'Provide both SHA-256 digests to compare.' };
  }
  if (!isValidSha256Hex(a)) {
    return { valid: false, match: false, error: 'Primary hash is not a valid 64-character hexadecimal SHA-256 digest.' };
  }
  if (!isValidSha256Hex(b)) {
    return { valid: false, match: false, error: 'Comparison hash is not a valid 64-character hexadecimal SHA-256 digest.' };
  }
  // Constant-length XOR comparison
  let diff = 0;
  for (let i = 0; i < 64; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return { valid: true, match: diff === 0 };
}

export function buildHashReportText(result: HashResult, uppercase = false): string {
  const digest = uppercase ? result.digestHex.toUpperCase() : result.digestHex;
  return [
    '============================================================',
    'CipherSift — CRYPTOGRAPHIC INTEGRITY HASH REPORT',
    '============================================================',
    `Algorithm       : SHA-256 (Web Crypto API / SubtleCrypto)`,
    `Target Type     : ${result.inputKind === 'file' ? 'Local File' : 'Text Payload'}`,
    `Target Label    : ${result.inputLabel}`,
    `Byte Size       : ${result.byteLength} bytes`,
    `Compute Time    : ${result.durationMs} ms`,
    `Generated (UTC) : ${result.computedAt}`,
    '------------------------------------------------------------',
    `SHA-256 Digest  : ${digest}`,
    '------------------------------------------------------------',
    'Note: SHA-256 is a one-way cryptographic hash function used',
    'for integrity verification. All processing occurred locally.',
    '============================================================',
  ].join('\n');
}
