// Real client-side PNG LSB (Least Significant Bit) Steganography via HTML5 Canvas
// + Optional Client-Side Web Crypto AES-256-GCM Password Encryption (PBKDF2-HMAC-SHA256)
// + Zero-Width Unicode Text Steganography
//
// PNG Header structure (8 bytes):
//   - Plaintext: 4-byte ASCII magic "CSFT" + 4-byte uint32 big-endian payload byte length + UTF-8 bytes
//   - Encrypted: 4-byte ASCII magic "CSFE" + 4-byte uint32 big-endian payload byte length
//                + [version: 1B (0x01) | salt: 16B | iv: 12B | AES-256-GCM ciphertext+tag]
//   - Legacy decode compatibility: also accepts "VYRA" plaintext headers

const MAGIC_PLAIN = [0x43, 0x53, 0x46, 0x54]; // "CSFT" (CipherSift plain)
const MAGIC_ENCRYPTED = [0x43, 0x53, 0x46, 0x45]; // "CSFE" (CipherSift AES-GCM encrypted)
const LEGACY_MAGIC_BYTES = [0x56, 0x59, 0x52, 0x41]; // Legacy compatibility
const HEADER_BYTE_LENGTH = 8; // 4 bytes magic + 4 bytes uint32 payload length

// AES-256-GCM wire constants (client-side Web Crypto API)
const CRYPTO_VERSION = 0x01;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const PBKDF2_ITERATIONS = 250_000;
export const AES_GCM_OVERHEAD_BYTES = 1 + SALT_LENGTH + IV_LENGTH + GCM_TAG_LENGTH; // 45 bytes

// Zero-Width Unicode Steganography alphabet
const ZW_ZERO = '\u200B'; // Zero-Width Space (bit 0)
const ZW_ONE = '\u200C'; // Zero-Width Non-Joiner (bit 1)
const ZW_SENTINEL = '\u200D'; // Zero-Width Joiner (frame delimiter)
const ZW_ALL_REGEX = /[\u200B\u200C\u200D\uFEFF]/g;
const ZW_FLAG_PLAIN = 0x00;
const ZW_FLAG_ENCRYPTED = 0x01;

export interface ImageDimensions {
  width: number;
  height: number;
  maxPayloadBytes: number;
}

export interface StegoEncodeResult {
  blob: Blob;
  dataUrl: string;
  width: number;
  height: number;
  payloadBytes: number;
  plaintextBytes: number;
  maxPayloadBytes: number;
  encodedFileSize: number;
  encrypted: boolean;
}

export interface StegoDecodeResult {
  message: string;
  payloadBytes: number;
  width: number;
  height: number;
  encrypted: boolean;
}

export interface ZeroWidthEncodeResult {
  stegoText: string;
  coverLength: number;
  stegoLength: number;
  hiddenBytes: number;
  invisibleCharCount: number;
  encrypted: boolean;
}

export interface ZeroWidthDecodeResult {
  message: string;
  visibleText: string;
  hiddenBytes: number;
  invisibleCharCount: number;
  encrypted: boolean;
}

export class StegoPasswordRequiredError extends Error {
  constructor(message = 'This payload is encrypted with AES-256-GCM. Enter the password to decrypt it.') {
    super(message);
    this.name = 'StegoPasswordRequiredError';
  }
}

// ---------------------------------------------------------------------------
// Client-Side Web Crypto AES-256-GCM Helpers
// ---------------------------------------------------------------------------

function assertWebCrypto(): Crypto {
  if (
    typeof globalThis === 'undefined' ||
    !globalThis.crypto ||
    !globalThis.crypto.subtle ||
    typeof globalThis.crypto.getRandomValues !== 'function'
  ) {
    throw new Error(
      'Web Crypto API (SubtleCrypto) is unavailable. Run in a secure context (HTTPS or localhost).'
    );
  }
  return globalThis.crypto;
}

async function deriveStegoAesKey(
  password: string,
  salt: Uint8Array,
  usage: 'encrypt' | 'decrypt'
): Promise<CryptoKey> {
  const cryptoObj = assertWebCrypto();
  const baseKey = await cryptoObj.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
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
    { name: 'AES-GCM', length: 256 },
    false,
    [usage]
  );
}

async function encryptBytesAesGcm(plainBytes: Uint8Array, password: string): Promise<Uint8Array> {
  const cryptoObj = assertWebCrypto();
  const salt = cryptoObj.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = cryptoObj.getRandomValues(new Uint8Array(IV_LENGTH));
  const key = await deriveStegoAesKey(password, salt, 'encrypt');

  const cipherBuffer = await cryptoObj.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    plainBytes as BufferSource
  );
  const cipherBytes = new Uint8Array(cipherBuffer);

  const packet = new Uint8Array(1 + SALT_LENGTH + IV_LENGTH + cipherBytes.length);
  packet[0] = CRYPTO_VERSION;
  packet.set(salt, 1);
  packet.set(iv, 1 + SALT_LENGTH);
  packet.set(cipherBytes, 1 + SALT_LENGTH + IV_LENGTH);
  return packet;
}

async function decryptBytesAesGcm(packet: Uint8Array, password: string): Promise<Uint8Array> {
  if (!password) {
    throw new StegoPasswordRequiredError();
  }
  if (packet.length < AES_GCM_OVERHEAD_BYTES) {
    throw new Error('Encrypted payload is truncated or corrupted.');
  }
  if (packet[0] !== CRYPTO_VERSION) {
    throw new Error(`Unsupported encryption format version (0x${packet[0].toString(16)}).`);
  }

  const cryptoObj = assertWebCrypto();
  const salt = packet.slice(1, 1 + SALT_LENGTH);
  const iv = packet.slice(1 + SALT_LENGTH, 1 + SALT_LENGTH + IV_LENGTH);
  const cipherBytes = packet.slice(1 + SALT_LENGTH + IV_LENGTH);
  const key = await deriveStegoAesKey(password, salt, 'decrypt');

  try {
    const plainBuffer = await cryptoObj.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      cipherBytes as BufferSource
    );
    return new Uint8Array(plainBuffer);
  } catch {
    throw new Error(
      'Decryption failed: Incorrect password or the hidden payload was modified/corrupted.'
    );
  }
}

// ---------------------------------------------------------------------------
// PNG LSB Steganography (with optional AES-256-GCM encryption)
// ---------------------------------------------------------------------------

export function calculateMaxPayloadBytes(width: number, height: number): number {
  // 3 usable channels (R, G, B) per pixel -> 3 bits per pixel
  const totalBits = width * height * 3;
  const totalBytes = Math.floor(totalBits / 8);
  return Math.max(0, totalBytes - HEADER_BYTE_LENGTH);
}

export function validatePngFile(file: File): void {
  const validMime = file.type === 'image/png';
  const validExt = file.name.toLowerCase().endsWith('.png');
  if (!validMime && !validExt) {
    throw new Error(
      'Only lossless PNG images are supported for LSB steganography. JPEG/WEBP lossy compression destroys hidden bits.'
    );
  }
  if (file.size === 0) {
    throw new Error('The selected PNG file is empty.');
  }
  if (file.size > 25 * 1024 * 1024) {
    throw new Error('Image exceeds the 25 MB browser processing safety limit.');
  }
}

// Canvas contexts are pinned to sRGB, and decoded images are loaded with
// `colorSpaceConversion: 'none'`. Together these stop the browser's colour
// management (premultiplied alpha, ICC/gAMA/cHRM profiles, Display-P3 displays)
// from silently rewriting RGB integers, which is what corrupts the hidden LSBs.
const CANVAS_CONTEXT_OPTIONS: CanvasRenderingContext2DSettings = {
  willReadFrequently: true,
  colorSpace: 'srgb',
};

type DecodedImageSource = HTMLImageElement | ImageBitmap;

async function decodeImageSource(file: Blob): Promise<DecodedImageSource> {
  const factory = (
    globalThis as {
      createImageBitmap?: (src: ImageBitmapSource, opts?: ImageBitmapOptions) => Promise<ImageBitmap>;
    }
  ).createImageBitmap;

  if (typeof factory === 'function') {
    try {
      return await factory(file, {
        colorSpaceConversion: 'none',
        premultiplyAlpha: 'none',
      });
    } catch {
      // Option set unsupported on this engine — fall through to <img> decoding.
    }
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    return await new Promise<HTMLImageElement>((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = () =>
        reject(new Error('Failed to decode image. The file may be corrupted or not a valid PNG.'));
      img.src = objectUrl;
    });
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

function imageDimensions(image: DecodedImageSource): { width: number; height: number } {
  const element = image as HTMLImageElement;
  if (typeof element.naturalWidth === 'number' && element.naturalWidth > 0) {
    return { width: element.naturalWidth, height: element.naturalHeight };
  }
  const bitmap = image as ImageBitmap;
  return { width: bitmap.width, height: bitmap.height };
}

// Extract `count` bytes from the RGB LSBs of a pixel buffer, using the exact
// bit order the encoder writes (3 bits per pixel: R, G, B).
function extractBits(pixels: Uint8ClampedArray, startByte: number, count: number): Uint8Array {
  const out = new Uint8Array(count);
  let bitCursor = startByte * 8;
  for (let i = 0; i < count; i++) {
    let byteVal = 0;
    for (let b = 0; b < 8; b++) {
      const pixelIndex = Math.floor(bitCursor / 3);
      const channel = bitCursor % 3;
      const offset = pixelIndex * 4 + channel;
      if (offset >= pixels.length) {
        throw new Error('Unexpected end of pixel buffer while extracting hidden payload.');
      }
      byteVal = (byteVal << 1) | (pixels[offset] & 1);
      bitCursor += 1;
    }
    out[i] = byteVal;
  }
  return out;
}

// Re-decode an exported PNG through the real extraction path and confirm every
// embedded bit survived, so a corrupt carrier is never handed back to the user.
async function verifyEmbeddedPacket(blob: Blob, packet: Uint8Array): Promise<boolean> {
  try {
    const image = await decodeImageSource(blob);
    const { width, height } = imageDimensions(image);
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', CANVAS_CONTEXT_OPTIONS);
    if (!ctx) return false;
    ctx.drawImage(image, 0, 0);
    const pixels = ctx.getImageData(0, 0, width, height).data;
    const recovered = extractBits(pixels, 0, packet.length);
    for (let i = 0; i < packet.length; i++) {
      if (recovered[i] !== packet[i]) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function inspectPngDimensions(file: File): Promise<ImageDimensions> {
  validatePngFile(file);
  const image = await decodeImageSource(file);
  const { width, height } = imageDimensions(image);
  return {
    width,
    height,
    maxPayloadBytes: calculateMaxPayloadBytes(width, height),
  };
}

export async function encodeMessageInPng(
  file: File,
  secretText: string,
  password?: string
): Promise<StegoEncodeResult> {
  validatePngFile(file);
  if (!secretText) {
    throw new Error('Enter a secret message to embed.');
  }

  const image = await decodeImageSource(file);
  const { width, height } = imageDimensions(image);
  const maxPayloadBytes = calculateMaxPayloadBytes(width, height);

  const plainBytes = new TextEncoder().encode(secretText);
  const useEncryption = Boolean(password && password.length > 0);
  const embeddedBytes = useEncryption
    ? await encryptBytesAesGcm(plainBytes, password!)
    : plainBytes;

  if (embeddedBytes.length > maxPayloadBytes) {
    throw new Error(
      `Payload (${embeddedBytes.length} bytes${useEncryption ? ', including 45B AES-GCM overhead' : ''}) exceeds image capacity (${maxPayloadBytes} bytes). Use a larger PNG or shorter message.`
    );
  }

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', CANVAS_CONTEXT_OPTIONS);
  if (!ctx) {
    throw new Error('HTML5 Canvas 2D context is unavailable in this browser.');
  }

  ctx.drawImage(image, 0, 0);
  const imageData = ctx.getImageData(0, 0, width, height);
  const pixels = imageData.data;

  // Build header + payload buffer
  const totalBytes = HEADER_BYTE_LENGTH + embeddedBytes.length;
  const packet = new Uint8Array(totalBytes);
  packet.set(useEncryption ? MAGIC_ENCRYPTED : MAGIC_PLAIN, 0);
  const view = new DataView(packet.buffer);
  view.setUint32(4, embeddedBytes.length, false); // big-endian
  packet.set(embeddedBytes, HEADER_BYTE_LENGTH);

  // Embed bits into RGB LSBs; force opaque alpha (255) on modified pixels so premultiplied alpha never alters RGB values
  let bitIndex = 0;
  const totalBits = packet.length * 8;

  for (let p = 0; p < pixels.length && bitIndex < totalBits; p += 4) {
    if (pixels[p + 3] < 255) {
      pixels[p + 3] = 255;
    }
    for (let channel = 0; channel < 3 && bitIndex < totalBits; channel++) {
      const bytePos = bitIndex >> 3;
      const bitPos = 7 - (bitIndex & 7);
      const bit = (packet[bytePos] >> bitPos) & 1;
      pixels[p + channel] = (pixels[p + channel] & 0xfe) | bit;
      bitIndex += 1;
    }
  }

  ctx.putImageData(imageData, 0, 0);

  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((b) => {
      if (!b) reject(new Error('Failed to export encoded PNG from Canvas.'));
      else resolve(b);
    }, 'image/png');
  });

  const dataUrl = canvas.toDataURL('image/png');

  // Round-trip integrity gate: re-decode the exported PNG exactly like the
  // extractor does and confirm every embedded bit survived the canvas export.
  if (!(await verifyEmbeddedPacket(blob, packet))) {
    throw new Error(
      'Round-trip integrity check failed: this browser altered the hidden bits while exporting the PNG ' +
        '(usually display colour management on a wide-gamut / Display-P3 screen, or a cover PNG carrying an ICC/gAMA colour profile). ' +
        'Re-save the cover as a plain sRGB PNG (strip its colour profile) or retry on a standard sRGB display.'
    );
  }

  return {
    blob,
    dataUrl,
    width,
    height,
    payloadBytes: embeddedBytes.length,
    plaintextBytes: plainBytes.length,
    maxPayloadBytes,
    encodedFileSize: blob.size,
    encrypted: useEncryption,
  };
}

export async function decodeMessageFromPng(
  file: File,
  password?: string
): Promise<StegoDecodeResult> {
  validatePngFile(file);
  const image = await decodeImageSource(file);
  const { width, height } = imageDimensions(image);
  const maxPayloadBytes = calculateMaxPayloadBytes(width, height);

  if (maxPayloadBytes <= 0) {
    throw new Error('Image dimensions are too small to contain a CipherSift steganography header.');
  }

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', CANVAS_CONTEXT_OPTIONS);
  if (!ctx) {
    throw new Error('HTML5 Canvas 2D context is unavailable in this browser.');
  }

  ctx.drawImage(image, 0, 0);
  const pixels = ctx.getImageData(0, 0, width, height).data;

  const header = extractBits(pixels, 0, HEADER_BYTE_LENGTH);
  const matchesPlain = MAGIC_PLAIN.every((b, i) => header[i] === b);
  const matchesEncrypted = MAGIC_ENCRYPTED.every((b, i) => header[i] === b);
  const matchesLegacy = LEGACY_MAGIC_BYTES.every((b, i) => header[i] === b);

  if (!matchesPlain && !matchesEncrypted && !matchesLegacy) {
    throw new Error(
      'No CipherSift hidden payload signature found in this PNG. Ensure the file was encoded here and not re-compressed.'
    );
  }

  const headerView = new DataView(header.buffer);
  const payloadLength = headerView.getUint32(4, false);

  if (payloadLength === 0 || payloadLength > maxPayloadBytes) {
    throw new Error(
      `Invalid or corrupted payload length header (${payloadLength} bytes; image capacity is ${maxPayloadBytes} bytes).`
    );
  }

  const rawPayloadBytes = extractBits(pixels, HEADER_BYTE_LENGTH, payloadLength);

  let decodedBytes: Uint8Array;
  if (matchesEncrypted) {
    if (!password) {
      throw new StegoPasswordRequiredError(
        'This PNG contains an AES-256-GCM encrypted payload. Enter the password to unlock and extract it.'
      );
    }
    decodedBytes = await decryptBytesAesGcm(rawPayloadBytes, password);
  } else {
    decodedBytes = rawPayloadBytes;
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  let message: string;
  try {
    message = decoder.decode(decodedBytes);
  } catch {
    throw new Error(
      'Extracted payload failed UTF-8 decoding. The image may have been modified after encoding.'
    );
  }

  return {
    message,
    payloadBytes: payloadLength,
    width,
    height,
    encrypted: matchesEncrypted,
  };
}

// ---------------------------------------------------------------------------
// Zero-Width Unicode Text Steganography (with optional AES-256-GCM encryption)
// ---------------------------------------------------------------------------

function bytesToZeroWidth(bytes: Uint8Array): string {
  const parts: string[] = [ZW_SENTINEL];
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    for (let bit = 7; bit >= 0; bit--) {
      parts.push((byte >> bit) & 1 ? ZW_ONE : ZW_ZERO);
    }
  }
  parts.push(ZW_SENTINEL);
  return parts.join('');
}

function zeroWidthToBytes(bitChars: string): Uint8Array {
  if (bitChars.length === 0 || bitChars.length % 8 !== 0) {
    throw new Error(
      'Corrupted or incomplete zero-width bit stream. Ensure the full text was copied without truncation.'
    );
  }
  const byteCount = bitChars.length / 8;
  const bytes = new Uint8Array(byteCount);
  for (let i = 0; i < byteCount; i++) {
    let val = 0;
    for (let b = 0; b < 8; b++) {
      const ch = bitChars[i * 8 + b];
      val = (val << 1) | (ch === ZW_ONE ? 1 : 0);
    }
    bytes[i] = val;
  }
  return bytes;
}

export async function encodeZeroWidthText(
  coverText: string,
  secretText: string,
  password?: string
): Promise<ZeroWidthEncodeResult> {
  const cleanCover = coverText.replace(ZW_ALL_REGEX, '');
  if (!cleanCover.trim()) {
    throw new Error('Enter visible cover text to carry the hidden message.');
  }
  if (!secretText) {
    throw new Error('Enter a secret message to hide inside the cover text.');
  }

  const plainBytes = new TextEncoder().encode(secretText);
  const useEncryption = Boolean(password && password.length > 0);
  const payloadBytes = useEncryption
    ? await encryptBytesAesGcm(plainBytes, password!)
    : plainBytes;

  // 1-byte header flag + payload bytes
  const packet = new Uint8Array(1 + payloadBytes.length);
  packet[0] = useEncryption ? ZW_FLAG_ENCRYPTED : ZW_FLAG_PLAIN;
  packet.set(payloadBytes, 1);

  const invisiblePayload = bytesToZeroWidth(packet);

  // Embed inside the visible text (right after first space or after first char) so trimming never strips it
  const firstSpaceIdx = cleanCover.indexOf(' ');
  const insertPos = firstSpaceIdx > 0 ? firstSpaceIdx : 1;
  const stegoText =
    cleanCover.slice(0, insertPos) + invisiblePayload + cleanCover.slice(insertPos);

  return {
    stegoText,
    coverLength: cleanCover.length,
    stegoLength: stegoText.length,
    hiddenBytes: payloadBytes.length,
    invisibleCharCount: invisiblePayload.length,
    encrypted: useEncryption,
  };
}

export async function decodeZeroWidthText(
  stegoText: string,
  password?: string
): Promise<ZeroWidthDecodeResult> {
  if (!stegoText) {
    throw new Error('Paste text containing zero-width characters to decode.');
  }

  const framedRegex = new RegExp(`${ZW_SENTINEL}([${ZW_ZERO}${ZW_ONE}]+)${ZW_SENTINEL}`);
  const match = stegoText.match(framedRegex);
  if (!match || !match[1]) {
    throw new Error(
      'No CipherSift zero-width hidden payload found in this text. Some apps strip invisible Unicode characters.'
    );
  }

  const bitChars = match[1];
  const packet = zeroWidthToBytes(bitChars);
  if (packet.length < 2) {
    throw new Error('Hidden zero-width payload is too short or corrupted.');
  }

  const flag = packet[0];
  const rawPayload = packet.slice(1);
  let decodedBytes: Uint8Array;
  let encrypted = false;

  if (flag === ZW_FLAG_ENCRYPTED) {
    encrypted = true;
    if (!password) {
      throw new StegoPasswordRequiredError(
        'This hidden zero-width message is encrypted with AES-256-GCM. Enter the password to decrypt it.'
      );
    }
    decodedBytes = await decryptBytesAesGcm(rawPayload, password);
  } else if (flag === ZW_FLAG_PLAIN) {
    decodedBytes = rawPayload;
  } else {
    throw new Error(`Unrecognized zero-width payload header flag (0x${flag.toString(16)}).`);
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  let message: string;
  try {
    message = decoder.decode(decodedBytes);
  } catch {
    throw new Error('Decoded zero-width bytes are not valid UTF-8.');
  }

  return {
    message,
    visibleText: stegoText.replace(ZW_ALL_REGEX, ''),
    hiddenBytes: rawPayload.length,
    invisibleCharCount: match[0].length,
    encrypted,
  };
}

export function visualizeZeroWidthChars(text: string): string {
  return text
    .replace(/\u200D/g, '[ZWJ]')
    .replace(/\u200B/g, '·')
    .replace(/\u200C/g, '•');
}

// ---------------------------------------------------------------------------
// Sample Cover PNG Generator
// ---------------------------------------------------------------------------

export async function generateSampleCoverPng(): Promise<File> {
  const canvas = document.createElement('canvas');
  canvas.width = 640;
  canvas.height = 400;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas unavailable.');

  const grad = ctx.createLinearGradient(0, 0, 640, 400);
  grad.addColorStop(0, '#0D0E14');
  grad.addColorStop(0.55, '#191422');
  grad.addColorStop(1, '#26101B');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 640, 400);

  ctx.strokeStyle = 'rgba(225, 29, 72, 0.16)';
  ctx.lineWidth = 1;
  for (let x = 0; x <= 640; x += 32) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, 400);
    ctx.stroke();
  }
  for (let y = 0; y <= 400; y += 32) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(640, y);
    ctx.stroke();
  }

  ctx.strokeStyle = 'rgba(251, 113, 133, 0.35)';
  ctx.lineWidth = 1.5;
  [60, 110, 160].forEach((r) => {
    ctx.beginPath();
    ctx.arc(320, 200, r, 0, Math.PI * 2);
    ctx.stroke();
  });

  ctx.fillStyle = '#F4F4F5';
  ctx.font = '600 20px monospace';
  ctx.fillText('CIPHERSIFT // SAMPLE COVER PNG', 140, 206);
  ctx.fillStyle = '#A1A1AA';
  ctx.font = '12px monospace';
  ctx.fillText('640x400 LOSSLESS RGB CARRIER', 216, 230);

  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob(
      (b) => (b ? resolve(b) : reject(new Error('Failed to generate sample PNG.'))),
      'image/png'
    );
  });

  return new File([blob], 'ciphersift-sample-cover.png', { type: 'image/png' });
}
