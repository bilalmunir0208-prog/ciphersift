import { BrowserCapability } from '../types';

export function detectBrowserCapabilities(): BrowserCapability[] {
  const hasCrypto = typeof window !== 'undefined' && typeof window.crypto !== 'undefined';
  const hasSubtle = hasCrypto && typeof window.crypto.subtle !== 'undefined';
  const hasRandomValues = hasCrypto && typeof window.crypto.getRandomValues === 'function';

  let hasCanvas = false;
  try {
    const c = document.createElement('canvas');
    hasCanvas = Boolean(c.getContext && c.getContext('2d'));
  } catch {
    hasCanvas = false;
  }

  const hasFileApi =
    typeof File !== 'undefined' &&
    typeof FileReader !== 'undefined' &&
    typeof Blob !== 'undefined';

  const hasWebRTC =
    typeof window !== 'undefined' &&
    (typeof window.RTCPeerConnection !== 'undefined' ||
      typeof (window as unknown as { webkitRTCPeerConnection?: unknown }).webkitRTCPeerConnection !==
        'undefined');

  let hasStorage = false;
  try {
    const key = '__ciphersift_cap_test__';
    window.localStorage.setItem(key, '1');
    window.localStorage.removeItem(key);
    hasStorage = true;
  } catch {
    hasStorage = false;
  }

  const isSecureContext = typeof window !== 'undefined' && Boolean(window.isSecureContext);

  return [
    {
      id: 'web-crypto',
      name: 'Web Crypto API (SubtleCrypto)',
      supported: hasSubtle && hasRandomValues,
      detail: hasSubtle
        ? 'Hardware-backed SHA-256, PBKDF2, and AES-256-GCM available locally.'
        : 'SubtleCrypto unavailable (requires HTTPS or localhost secure context).',
      usedBy: 'Hash Generator, Encryption Lab',
    },
    {
      id: 'canvas-2d',
      name: 'HTML5 Canvas 2D Pixel Engine',
      supported: hasCanvas,
      detail: hasCanvas
        ? 'Direct RGBA pixel buffer access available for LSB encoding and forensic stats.'
        : 'Canvas 2D context could not be initialized.',
      usedBy: 'Steganography Lab, Deepfake Detector',
    },
    {
      id: 'file-api',
      name: 'Browser File & ArrayBuffer API',
      supported: hasFileApi,
      detail: hasFileApi
        ? 'Client-side binary file inspection without external uploads.'
        : 'File API support missing.',
      usedBy: 'Hash Generator, Steganography, Deepfake Detector',
    },
    {
      id: 'webrtc',
      name: 'WebRTC RTCPeerConnection',
      supported: hasWebRTC,
      detail: hasWebRTC
        ? 'Local ICE candidate gathering supported for privacy inspection.'
        : 'WebRTC API blocked or disabled by browser policy/extension.',
      usedBy: 'WebRTC Leak Detector',
    },
    {
      id: 'local-storage',
      name: 'Local Browser Storage',
      supported: hasStorage,
      detail: hasStorage
        ? 'Available for sanitized scan history and UI preferences.'
        : 'Storage unavailable or restricted in private browsing mode.',
      usedBy: 'Scan History, Settings',
    },
    {
      id: 'secure-context',
      name: 'Secure Browser Context',
      supported: isSecureContext,
      detail: isSecureContext
        ? 'Running in a trusted context (HTTPS / localhost) required for Web Crypto.'
        : 'Insecure HTTP origin; some cryptographic APIs may be restricted.',
      usedBy: 'Core Platform Security',
    },
  ];
}
