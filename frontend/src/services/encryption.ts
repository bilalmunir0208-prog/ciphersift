// Real browser-based Authenticated Encryption using Web Crypto API
// KDF: PBKDF2-HMAC-SHA256 (250,000 iterations, random 16-byte salt)
// Cipher: AES-256-GCM (random 12-byte IV, 128-bit authentication tag)
// Binary wire format: [version: 1 byte (0x01)] [salt: 16 bytes] [iv: 12 bytes] [ciphertext+tag: N bytes] -> Base64

const FORMAT_VERSION = 0x01;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const PBKDF2_ITERATIONS = 250_000;

export interface EncryptionResult {
  ciphertextBase64: string;
  saltHex: string;
  ivHex: string;
  iterations: number;
  algorithm: 'AES-256-GCM';
  kdf: 'PBKDF2-HMAC-SHA256';
  plaintextBytes: number;
  ciphertextBytes: number;
  durationMs: number;
}

export interface DecryptionResult {
  plaintext: string;
  saltHex: string;
  ivHex: string;
  durationMs: number;
}

function assertWebCrypto(): Crypto {
  if (
    typeof window === 'undefined' ||
    !window.crypto ||
    !window.crypto.subtle ||
    typeof window.crypto.getRandomValues !== 'function'
  ) {
    throw new Error(
      'Web Crypto API (SubtleCrypto + CSPRNG) is unavailable. Run in a secure context (HTTPS or localhost).'
    );
  }
  return window.crypto;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
    throw new Error('Input is not valid Base64 ciphertext.');
  }
  try {
    const binary = atob(cleaned);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    throw new Error('Failed to decode Base64 payload. Verify the full ciphertext was copied.');
  }
}

async function deriveAesGcmKey(
  password: string,
  salt: Uint8Array,
  usage: 'encrypt' | 'decrypt'
): Promise<CryptoKey> {
  const cryptoObj = assertWebCrypto();
  const passwordBytes = new TextEncoder().encode(password);
  const baseKey = await cryptoObj.subtle.importKey(
    'raw',
    passwordBytes,
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return cryptoObj.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    [usage]
  );
}

export async function encryptTextAesGcm(
  plaintext: string,
  password: string
): Promise<EncryptionResult> {
  if (!plaintext) {
    throw new Error('Enter plaintext to encrypt.');
  }
  if (!password || password.length < 6) {
    throw new Error('Enter a password of at least 6 characters (12+ recommended).');
  }

  const cryptoObj = assertWebCrypto();
  const start = performance.now();

  const salt = cryptoObj.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = cryptoObj.getRandomValues(new Uint8Array(IV_LENGTH));
  const key = await deriveAesGcmKey(password, salt, 'encrypt');

  const plainBytes = new TextEncoder().encode(plaintext);
  const cipherBuffer = await cryptoObj.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as BufferSource,
    },
    key,
    plainBytes
  );
  const cipherBytes = new Uint8Array(cipherBuffer);

  // Assemble versioned self-contained payload
  const packet = new Uint8Array(1 + SALT_LENGTH + IV_LENGTH + cipherBytes.length);
  packet[0] = FORMAT_VERSION;
  packet.set(salt, 1);
  packet.set(iv, 1 + SALT_LENGTH);
  packet.set(cipherBytes, 1 + SALT_LENGTH + IV_LENGTH);

  return {
    ciphertextBase64: bytesToBase64(packet),
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    iterations: PBKDF2_ITERATIONS,
    algorithm: 'AES-256-GCM',
    kdf: 'PBKDF2-HMAC-SHA256',
    plaintextBytes: plainBytes.byteLength,
    ciphertextBytes: packet.byteLength,
    durationMs: Number((performance.now() - start).toFixed(2)),
  };
}

export async function decryptTextAesGcm(
  ciphertextBase64: string,
  password: string
): Promise<DecryptionResult> {
  if (!ciphertextBase64.trim()) {
    throw new Error('Paste the Base64 encrypted payload to decrypt.');
  }
  if (!password) {
    throw new Error('Enter the decryption password.');
  }

  const cryptoObj = assertWebCrypto();
  const start = performance.now();

  const packet = base64ToBytes(ciphertextBase64);
  const minLength = 1 + SALT_LENGTH + IV_LENGTH + 16; // 16-byte GCM auth tag minimum
  if (packet.length < minLength) {
    throw new Error('Encrypted payload is truncated or corrupted.');
  }

  const version = packet[0];
  if (version !== FORMAT_VERSION) {
    throw new Error(`Unsupported payload version byte (0x${version.toString(16)}). Expected CipherSift v1 payload.`);
  }

  const salt = packet.slice(1, 1 + SALT_LENGTH);
  const iv = packet.slice(1 + SALT_LENGTH, 1 + SALT_LENGTH + IV_LENGTH);
  const cipherBytes = packet.slice(1 + SALT_LENGTH + IV_LENGTH);

  const key = await deriveAesGcmKey(password, salt, 'decrypt');

  try {
    const plainBuffer = await cryptoObj.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv as BufferSource,
      },
      key,
      cipherBytes
    );
    const plaintext = new TextDecoder('utf-8', { fatal: true }).decode(plainBuffer);
    return {
      plaintext,
      saltHex: bytesToHex(salt),
      ivHex: bytesToHex(iv),
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  } catch {
    throw new Error(
      'Decryption failed: Invalid password or ciphertext failed AES-GCM integrity verification (tampered/corrupted data).'
    );
  }
}

export function evaluatePasswordStrength(password: string): {
  score: number;
  label: 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
  color: string;
} {
  if (!password) return { score: 0, label: 'Weak', color: '#EF4444' };
  let pts = 0;
  if (password.length >= 8) pts += 25;
  if (password.length >= 12) pts += 20;
  if (password.length >= 16) pts += 15;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) pts += 15;
  if (/\d/.test(password)) pts += 10;
  if (/[^A-Za-z0-9]/.test(password)) pts += 15;

  const score = Math.min(100, pts);
  if (score >= 85) return { score, label: 'Very Strong', color: '#22C55E' };
  if (score >= 60) return { score, label: 'Strong', color: '#22C55E' };
  if (score >= 40) return { score, label: 'Fair', color: '#F59E0B' };
  return { score, label: 'Weak', color: '#EF4444' };
}
