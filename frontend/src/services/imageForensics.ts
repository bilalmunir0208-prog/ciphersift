import { RiskClassification } from '../types';
import { classifyRiskScore } from '../utils/formatters';

export interface ForensicFinding {
  id: string;
  category: 'Metadata' | 'Compression & Artifacts' | 'Pixel Statistics' | 'Geometry & Format';
  title: string;
  status: 'PASS' | 'WARNING' | 'FAIL';
  detail: string;
  metric?: string;
}

export interface ImageForensicsResult {
  fileName: string;
  mimeType: string;
  detectedFormat: string;
  fileSize: number;
  width: number;
  height: number;
  aspectRatio: string;
  metadataFound: string[];
  softwareSignatures: string[];
  heuristicAnomalyScore: number; // 0-100 experimental heuristic index (NOT proof of deepfake)
  classification: RiskClassification;
  metrics: {
    noiseVariance: number;
    edgeSharpnessIndex: number;
    blockBoundaryRatio: number;
    colorEntropy: number;
    clippedPixelPercent: number;
  };
  findings: ForensicFinding[];
  modelSlotStatus: string;
  disclaimer: string;
  analyzedAt: string;
}

const ACCEPTED_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const ACCEPTED_EXTS = ['.jpg', '.jpeg', '.png', '.webp'];

const SOFTWARE_KEYWORDS = [
  'Adobe Photoshop',
  'Photoshop',
  'GIMP',
  'Canva',
  'Midjourney',
  'Stable Diffusion',
  'DALL-E',
  'ComfyUI',
  'AUTOMATIC1111',
  'Firefly',
  'C2PA',
  'Lightroom',
  'Snapseed',
  'FaceApp',
  'Remini',
];

const CAMERA_MARKERS = ['Exif', 'Canon', 'Nikon', 'SONY', 'Apple', 'iPhone', 'Samsung', 'FUJIFILM', 'Google', 'Pixel', 'OLYMPUS', 'LEICA'];

export const DEEPFAKE_DISCLAIMER =
  'Experimental frontend image forensics. Results are not proof of authenticity or manipulation.';

export function validateForensicImageFile(file: File): void {
  const lower = file.name.toLowerCase();
  const validExt = ACCEPTED_EXTS.some((ext) => lower.endsWith(ext));
  const validMime = ACCEPTED_TYPES.has(file.type);

  if (!validMime && !validExt) {
    throw new Error('Unsupported image format. Please upload JPG, JPEG, PNG, or WEBP.');
  }
  if (file.size === 0) {
    throw new Error('Uploaded file is empty.');
  }
  if (file.size > 30 * 1024 * 1024) {
    throw new Error('Image exceeds the 30 MB client-side analysis safety cap.');
  }
}

function detectMagicFormat(bytes: Uint8Array): string {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'JPEG (FF D8 FF)';
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return 'PNG (89 50 4E 47)';
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'WEBP (RIFF/WEBP)';
  }
  return 'Unknown binary signature';
}

function extractAsciiWindow(bytes: Uint8Array): string {
  // Inspect first 128 KB and tail 32 KB for header/EXIF/XMP/PNG tEXt metadata strings
  const headLen = Math.min(bytes.length, 131072);
  let out = '';
  for (let i = 0; i < headLen; i++) {
    const b = bytes[i];
    out += b >= 32 && b <= 126 ? String.fromCharCode(b) : ' ';
  }
  if (bytes.length > headLen) {
    const tailStart = Math.max(headLen, bytes.length - 32768);
    out += ' ';
    for (let i = tailStart; i < bytes.length; i++) {
      const b = bytes[i];
      out += b >= 32 && b <= 126 ? String.fromCharCode(b) : ' ';
    }
  }
  return out;
}

function gcd(a: number, b: number): number {
  let x = Math.abs(a);
  let y = Math.abs(b);
  while (y) {
    const t = y;
    y = x % y;
    x = t;
  }
  return x || 1;
}

export async function analyzeImageForensics(file: File): Promise<ImageForensicsResult> {
  validateForensicImageFile(file);

  const arrayBuffer = await file.arrayBuffer();
  const bytes = new Uint8Array(arrayBuffer);
  const detectedFormat = detectMagicFormat(bytes);
  const asciiHeader = extractAsciiWindow(bytes);

  // Decode via Image + Canvas
  const objectUrl = URL.createObjectURL(file);
  let img: HTMLImageElement;
  try {
    img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Image decoding failed. The file may be corrupted.'));
      el.src = objectUrl;
    });
  } finally {
    URL.revokeObjectURL(objectUrl);
  }

  const width = img.naturalWidth;
  const height = img.naturalHeight;
  const divisor = gcd(width, height);
  const aspectRatio = `${Math.round(width / divisor)}:${Math.round(height / divisor)}`;

  // Scale down to max 512px for fast, deterministic pixel forensics
  const maxDim = 512;
  const scale = Math.min(1, maxDim / Math.max(width, height));
  const sampleW = Math.max(16, Math.round(width * scale));
  const sampleH = Math.max(16, Math.round(height * scale));

  const canvas = document.createElement('canvas');
  canvas.width = sampleW;
  canvas.height = sampleH;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) {
    throw new Error('Canvas 2D context is unavailable.');
  }

  ctx.drawImage(img, 0, 0, sampleW, sampleH);
  const { data } = ctx.getImageData(0, 0, sampleW, sampleH);

  // Compute grayscale luminance array, histogram entropy, clipped pixels, Laplacian edge energy, and 8x8 block discontinuity
  const pixelCount = sampleW * sampleH;
  const lum = new Float32Array(pixelCount);
  const hist = new Uint32Array(256);
  let clippedCount = 0;

  for (let i = 0; i < pixelCount; i++) {
    const r = data[i * 4];
    const g = data[i * 4 + 1];
    const b = data[i * 4 + 2];
    const y = 0.299 * r + 0.587 * g + 0.114 * b;
    lum[i] = y;
    hist[Math.min(255, Math.max(0, Math.round(y)))] += 1;
    if ((r === 0 && g === 0 && b === 0) || (r === 255 && g === 255 && b === 255)) {
      clippedCount += 1;
    }
  }

  // Shannon entropy of luminance histogram (0 - 8 bits)
  let colorEntropy = 0;
  for (let b = 0; b < 256; b++) {
    if (hist[b] > 0) {
      const p = hist[b] / pixelCount;
      colorEntropy -= p * Math.log2(p);
    }
  }

  // High-frequency noise variance & Laplacian sharpness estimate
  let laplacianSum = 0;
  let laplacianSqSum = 0;
  let innerCount = 0;
  for (let y = 1; y < sampleH - 1; y++) {
    for (let x = 1; x < sampleW - 1; x++) {
      const idx = y * sampleW + x;
      const lap =
        4 * lum[idx] -
        lum[idx - 1] -
        lum[idx + 1] -
        lum[idx - sampleW] -
        lum[idx + sampleW];
      const absLap = Math.abs(lap);
      laplacianSum += absLap;
      laplacianSqSum += lap * lap;
      innerCount += 1;
    }
  }
  const edgeSharpnessIndex = innerCount > 0 ? laplacianSum / innerCount : 0;
  const noiseVariance =
    innerCount > 0 ? Math.sqrt(Math.max(0, laplacianSqSum / innerCount - edgeSharpnessIndex * edgeSharpnessIndex)) : 0;

  // 8x8 JPEG block boundary discontinuity ratio (compare gradients at x%8==0 vs interior)
  let boundaryGrad = 0;
  let boundaryCount = 0;
  let interiorGrad = 0;
  let interiorCount = 0;
  for (let y = 0; y < sampleH; y++) {
    for (let x = 1; x < sampleW; x++) {
      const diff = Math.abs(lum[y * sampleW + x] - lum[y * sampleW + x - 1]);
      if (x % 8 === 0) {
        boundaryGrad += diff;
        boundaryCount += 1;
      } else {
        interiorGrad += diff;
        interiorCount += 1;
      }
    }
  }
  const avgBoundary = boundaryCount > 0 ? boundaryGrad / boundaryCount : 0;
  const avgInterior = interiorCount > 0 ? interiorGrad / interiorCount : 1;
  const blockBoundaryRatio = avgInterior > 0.01 ? avgBoundary / avgInterior : 1;
  const clippedPixelPercent = (clippedCount / pixelCount) * 100;

  // Metadata & software marker inspection
  const metadataFound: string[] = [];
  if (asciiHeader.includes('Exif')) metadataFound.push('EXIF Header Block');
  if (asciiHeader.includes('JFIF')) metadataFound.push('JFIF Marker');
  if (asciiHeader.includes('http://ns.adobe.com/xap') || asciiHeader.includes('xmpmeta')) {
    metadataFound.push('Adobe XMP Packet');
  }
  if (asciiHeader.includes('ICC_PROFILE')) metadataFound.push('ICC Color Profile');
  if (asciiHeader.includes('tEXt') || asciiHeader.includes('iTXt')) {
    metadataFound.push('PNG Text Metadata Chunk (tEXt/iTXt)');
  }
  const detectedCamera = CAMERA_MARKERS.filter((m) => m !== 'Exif' && asciiHeader.includes(m));
  if (detectedCamera.length > 0) {
    metadataFound.push(`Device/Camera string marker: ${detectedCamera.slice(0, 2).join(', ')}`);
  }

  const softwareSignatures = SOFTWARE_KEYWORDS.filter((kw) =>
    asciiHeader.toLowerCase().includes(kw.toLowerCase())
  );

  // Build transparent heuristic findings
  const findings: ForensicFinding[] = [];
  let anomalyScore = 10; // Baseline neutral uncertainty

  // 1. Metadata presence
  if (softwareSignatures.length > 0) {
    const isGenerative = softwareSignatures.some((s) =>
      /midjourney|stable diffusion|dall-e|comfyui|automatic1111|firefly/i.test(s)
    );
    anomalyScore += isGenerative ? 35 : 18;
    findings.push({
      id: 'meta-sw',
      category: 'Metadata',
      title: isGenerative ? 'Generative/AI software signature in file metadata' : 'Image editing software metadata found',
      status: isGenerative ? 'FAIL' : 'WARNING',
      detail: `Detected software string(s): ${softwareSignatures.join(', ')}. Metadata can be edited or stripped, so treat as supporting evidence only.`,
      metric: softwareSignatures.join(', '),
    });
  } else if (metadataFound.length === 0) {
    anomalyScore += 16;
    findings.push({
      id: 'meta-empty',
      category: 'Metadata',
      title: 'Stripped or absent EXIF/camera metadata',
      status: 'WARNING',
      detail: 'No EXIF, XMP, or device markers were found. Social media platforms, screenshots, and generative tools all strip EXIF.',
      metric: '0 markers',
    });
  } else {
    findings.push({
      id: 'meta-present',
      category: 'Metadata',
      title: 'Standard container metadata markers observed',
      status: 'PASS',
      detail: `Observed ${metadataFound.join(', ')}. Presence of headers does not prove authenticity.`,
      metric: `${metadataFound.length} markers`,
    });
  }

  // 2. Format & Magic bytes consistency
  const extLower = file.name.toLowerCase();
  const formatMismatch =
    (extLower.endsWith('.png') && !detectedFormat.startsWith('PNG')) ||
    ((extLower.endsWith('.jpg') || extLower.endsWith('.jpeg')) && !detectedFormat.startsWith('JPEG')) ||
    (extLower.endsWith('.webp') && !detectedFormat.startsWith('WEBP'));

  if (formatMismatch) {
    anomalyScore += 18;
    findings.push({
      id: 'fmt-mismatch',
      category: 'Geometry & Format',
      title: 'File extension disagrees with binary magic bytes',
      status: 'FAIL',
      detail: `Filename ends with "${file.name.split('.').pop()}" but binary signature reads ${detectedFormat}.`,
      metric: detectedFormat,
    });
  } else {
    findings.push({
      id: 'fmt-ok',
      category: 'Geometry & Format',
      title: 'Binary file header matches declared image format',
      status: 'PASS',
      detail: `Verified ${detectedFormat} signature (${width}×${height}, ratio ${aspectRatio}).`,
      metric: `${width}×${height}`,
    });
  }

  // 3. Common diffusion / synthetic square resolution check
  const isCommonSyntheticSquare =
    width === height && [512, 768, 1024, 1536, 2048].includes(width);
  if (isCommonSyntheticSquare) {
    anomalyScore += 14;
    findings.push({
      id: 'geo-square',
      category: 'Geometry & Format',
      title: 'Exact power-of-two / common generative resolution',
      status: 'WARNING',
      detail: `Dimensions ${width}×${height} match common default outputs of generative models (also used for cropped avatars).`,
      metric: `${width}×${height} (1:1)`,
    });
  }

  // 4. Compression & 8x8 block artifacts
  if (blockBoundaryRatio > 1.18) {
    anomalyScore += 15;
    findings.push({
      id: 'comp-block',
      category: 'Compression & Artifacts',
      title: 'Elevated 8×8 block boundary discontinuity',
      status: 'WARNING',
      detail: 'Noticeable periodic 8×8 block edges suggest heavy JPEG compression or re-saving after editing.',
      metric: `Ratio ${blockBoundaryRatio.toFixed(2)}`,
    });
  } else {
    findings.push({
      id: 'comp-ok',
      category: 'Compression & Artifacts',
      title: 'Consistent spatial block transitions',
      status: 'PASS',
      detail: 'No severe 8×8 compression grid anomalies detected in sampled luminance.',
      metric: `Ratio ${blockBoundaryRatio.toFixed(2)}`,
    });
  }

  // 5. Pixel noise & smoothness statistics
  if (noiseVariance < 4.5) {
    anomalyScore += 14;
    findings.push({
      id: 'px-smooth',
      category: 'Pixel Statistics',
      title: 'Unusually low sensor noise / over-smoothed texture',
      status: 'WARNING',
      detail: 'Very low high-frequency noise variance can occur in synthetic renders, heavy denoising, or flat graphics.',
      metric: `σ = ${noiseVariance.toFixed(2)}`,
    });
  } else {
    findings.push({
      id: 'px-noise',
      category: 'Pixel Statistics',
      title: 'Natural high-frequency luminance variance observed',
      status: 'PASS',
      detail: `Sampled luminance entropy (${colorEntropy.toFixed(2)} bits) and edge variance fall within typical photographic ranges.`,
      metric: `σ = ${noiseVariance.toFixed(2)}`,
    });
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(anomalyScore)));

  return {
    fileName: file.name,
    mimeType: file.type || 'unknown',
    detectedFormat,
    fileSize: file.size,
    width,
    height,
    aspectRatio,
    metadataFound,
    softwareSignatures,
    heuristicAnomalyScore: clampedScore,
    classification: classifyRiskScore(clampedScore),
    metrics: {
      noiseVariance: Number(noiseVariance.toFixed(2)),
      edgeSharpnessIndex: Number(edgeSharpnessIndex.toFixed(2)),
      blockBoundaryRatio: Number(blockBoundaryRatio.toFixed(2)),
      colorEntropy: Number(colorEntropy.toFixed(2)),
      clippedPixelPercent: Number(clippedPixelPercent.toFixed(2)),
    },
    findings,
    modelSlotStatus: 'Not Loaded (Client-Side Heuristic Demo Mode — ONNX/WebGPU Classifier Slot Ready)',
    disclaimer: DEEPFAKE_DISCLAIMER,
    analyzedAt: new Date().toISOString(),
  };
}

export async function generateSampleForensicImage(): Promise<File> {
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas unavailable.');

  const grad = ctx.createRadialGradient(256, 210, 30, 256, 256, 280);
  grad.addColorStop(0, '#3F1D2E');
  grad.addColorStop(0.6, '#171721');
  grad.addColorStop(1, '#09090B');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 512, 512);

  // Subtle geometric portrait silhouette placeholder for forensic test
  ctx.fillStyle = '#272733';
  ctx.beginPath();
  ctx.arc(256, 200, 74, 0, Math.PI * 2);
  ctx.fill();
  ctx.beginPath();
  ctx.ellipse(256, 385, 130, 95, 0, Math.PI, 0, false);
  ctx.fill();

  ctx.strokeStyle = 'rgba(225, 29, 72, 0.45)';
  ctx.lineWidth = 2;
  ctx.strokeRect(24, 24, 464, 464);

  ctx.fillStyle = '#F4F4F5';
  ctx.font = '600 15px monospace';
  ctx.fillText('CIPHERSIFT SYNTHETIC TEST SAMPLE (512x512)', 52, 468);

  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error('Failed to generate sample image.'))), 'image/jpeg', 0.72);
  });

  return new File([blob], 'ciphersift-synthetic-demo-512.jpg', { type: 'image/jpeg' });
}
