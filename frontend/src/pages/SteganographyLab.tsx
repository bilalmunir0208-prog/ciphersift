import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Copy,
  Download,
  Eraser,
  Eye,
  EyeOff,
  Image as ImageIcon,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
  Type,
  Unlock,
  Upload,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { EmptyState } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import { evaluatePasswordStrength } from '../services/encryption';
import {
  AES_GCM_OVERHEAD_BYTES,
  decodeMessageFromPng,
  decodeZeroWidthText,
  encodeMessageInPng,
  encodeZeroWidthText,
  generateSampleCoverPng,
  ImageDimensions,
  inspectPngDimensions,
  StegoDecodeResult,
  StegoEncodeResult,
  StegoPasswordRequiredError,
  visualizeZeroWidthChars,
  ZeroWidthDecodeResult,
  ZeroWidthEncodeResult,
} from '../services/steganography';
import { copyToClipboard, formatBytes } from '../utils/formatters';

type LabTab = 'encode' | 'decode' | 'zero-width';

export function SteganographyLab() {
  const { addScanRecord } = useAppContext();
  const { notify } = useToast();

  const [tab, setTab] = useState<LabTab>('encode');

  // PNG Encode states
  const [coverFile, setCoverFile] = useState<File | null>(null);
  const [coverPreviewUrl, setCoverPreviewUrl] = useState<string | null>(null);
  const [coverDims, setCoverDims] = useState<ImageDimensions | null>(null);
  const [secretText, setSecretText] = useState('');
  const [encodePassword, setEncodePassword] = useState('');
  const [showEncodePassword, setShowEncodePassword] = useState(false);
  const [encodeLoading, setEncodeLoading] = useState(false);
  const [encodeError, setEncodeError] = useState<string | null>(null);
  const [encodeResult, setEncodeResult] = useState<StegoEncodeResult | null>(null);

  // PNG Decode states
  const [stegoFile, setStegoFile] = useState<File | null>(null);
  const [stegoPreviewUrl, setStegoPreviewUrl] = useState<string | null>(null);
  const [decodePassword, setDecodePassword] = useState('');
  const [showDecodePassword, setShowDecodePassword] = useState(false);
  const [decodeNeedsPassword, setDecodeNeedsPassword] = useState(false);
  const [decodeLoading, setDecodeLoading] = useState(false);
  const [decodeError, setDecodeError] = useState<string | null>(null);
  const [decodeResult, setDecodeResult] = useState<StegoDecodeResult | null>(null);

  // Zero-Width Text Hiding states
  const [zwCoverText, setZwCoverText] = useState('');
  const [zwSecretText, setZwSecretText] = useState('');
  const [zwEncodePassword, setZwEncodePassword] = useState('');
  const [showZwEncodePassword, setShowZwEncodePassword] = useState(false);
  const [zwEncodeLoading, setZwEncodeLoading] = useState(false);
  const [zwEncodeError, setZwEncodeError] = useState<string | null>(null);
  const [zwEncodeResult, setZwEncodeResult] = useState<ZeroWidthEncodeResult | null>(null);
  const [zwShowMarkers, setZwShowMarkers] = useState(false);

  const [zwDecodeInput, setZwDecodeInput] = useState('');
  const [zwDecodePassword, setZwDecodePassword] = useState('');
  const [showZwDecodePassword, setShowZwDecodePassword] = useState(false);
  const [zwDecodeNeedsPassword, setZwDecodeNeedsPassword] = useState(false);
  const [zwDecodeLoading, setZwDecodeLoading] = useState(false);
  const [zwDecodeError, setZwDecodeError] = useState<string | null>(null);
  const [zwDecodeResult, setZwDecodeResult] = useState<ZeroWidthDecodeResult | null>(null);

  const encodeInputRef = useRef<HTMLInputElement>(null);
  const decodeInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    return () => {
      if (coverPreviewUrl) URL.revokeObjectURL(coverPreviewUrl);
    };
  }, [coverPreviewUrl]);

  useEffect(() => {
    return () => {
      if (stegoPreviewUrl) URL.revokeObjectURL(stegoPreviewUrl);
    };
  }, [stegoPreviewUrl]);

  const secretByteLength = useMemo(
    () => new TextEncoder().encode(secretText).length,
    [secretText]
  );

  const effectivePayloadBytes = useMemo(() => {
    if (secretByteLength === 0) return 0;
    return encodePassword.length > 0
      ? secretByteLength + AES_GCM_OVERHEAD_BYTES
      : secretByteLength;
  }, [secretByteLength, encodePassword]);

  const capacityPercent = useMemo(() => {
    if (!coverDims || coverDims.maxPayloadBytes <= 0) return 0;
    return Math.min(100, Math.round((effectivePayloadBytes / coverDims.maxPayloadBytes) * 100));
  }, [coverDims, effectivePayloadBytes]);

  const encodePasswordStrength = useMemo(
    () => evaluatePasswordStrength(encodePassword),
    [encodePassword]
  );

  // -------------------------------------------------------------------------
  // PNG LSB Handlers
  // -------------------------------------------------------------------------

  const handleSelectCoverFile = async (file: File | undefined) => {
    if (!file) return;
    setEncodeError(null);
    setEncodeResult(null);
    try {
      const dims = await inspectPngDimensions(file);
      if (coverPreviewUrl) URL.revokeObjectURL(coverPreviewUrl);
      setCoverFile(file);
      setCoverDims(dims);
      setCoverPreviewUrl(URL.createObjectURL(file));
      notify(
        'info',
        'Cover PNG loaded',
        `${dims.width}×${dims.height} (${formatBytes(dims.maxPayloadBytes)} capacity)`
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Invalid PNG image.';
      setEncodeError(message);
      notify('error', 'Invalid cover image', message);
    }
  };

  const handleGenerateSampleCover = async () => {
    try {
      const sample = await generateSampleCoverPng();
      await handleSelectCoverFile(sample);
    } catch (err) {
      notify('error', 'Sample generation failed', err instanceof Error ? err.message : undefined);
    }
  };

  const handleEncode = async () => {
    if (!coverFile) {
      setEncodeError('Upload a PNG cover image or generate a sample PNG first.');
      return;
    }
    if (!secretText) {
      setEncodeError('Enter a secret text payload to embed into the PNG pixels.');
      return;
    }

    setEncodeError(null);
    setEncodeLoading(true);
    try {
      const res = await encodeMessageInPng(
        coverFile,
        secretText,
        encodePassword.length > 0 ? encodePassword : undefined
      );
      setEncodeResult(res);

      // Privacy: NEVER log the secret message or password into scan history
      addScanRecord({
        moduleId: 'steganography',
        moduleName: 'Steganography Lab',
        target: `LSB Encode${res.encrypted ? ' (AES-GCM)' : ''}: ${coverFile.name} (${res.width}×${res.height})`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: res.encrypted
          ? `Encrypted (${res.payloadBytes}B AES-256-GCM) and embedded into lossless PNG RGB LSBs locally.`
          : `Embedded ${res.payloadBytes} bytes into lossless PNG RGB LSBs locally via Canvas.`,
        findings: [
          `Embedded size: ${res.payloadBytes} / ${res.maxPayloadBytes} bytes`,
          res.encrypted
            ? 'Protection: Client-side Web Crypto PBKDF2-SHA256 + AES-256-GCM (CSFE header)'
            : 'Header signature: CipherSift (CSFT) + 32-bit length prefix (unencrypted)',
          'Secret payload and passphrase were not stored in history',
        ],
        modeTag: res.encrypted ? 'Real Web Crypto' : 'Canvas LSB',
      });

      notify(
        'success',
        res.encrypted ? 'Encrypted payload embedded in PNG' : 'Payload embedded in PNG',
        `Encoded ${res.payloadBytes} bytes into lossless pixel LSBs${res.encrypted ? ' with AES-256-GCM' : ''}.`
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Encoding failed.';
      setEncodeError(message);
      notify('error', 'Encoding error', message);
    } finally {
      setEncodeLoading(false);
    }
  };

  const handleDownloadEncoded = () => {
    if (!encodeResult || !coverFile) return;
    const url = URL.createObjectURL(encodeResult.blob);
    const baseName = coverFile.name.replace(/\.png$/i, '');
    const a = document.createElement('a');
    a.href = url;
    a.download = `${baseName}-ciphersift${encodeResult.encrypted ? '-aes' : ''}-encoded.png`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify('success', 'Encoded PNG downloaded');
  };

  const handleSendEncodedToDecode = () => {
    if (!encodeResult || !coverFile) return;
    const baseName = coverFile.name.replace(/\.png$/i, '');
    const file = new File(
      [encodeResult.blob],
      `${baseName}-ciphersift${encodeResult.encrypted ? '-aes' : ''}-encoded.png`,
      { type: 'image/png' }
    );
    if (stegoPreviewUrl) URL.revokeObjectURL(stegoPreviewUrl);
    setStegoFile(file);
    setStegoPreviewUrl(URL.createObjectURL(file));
    setDecodeError(null);
    setDecodeResult(null);
    setDecodeNeedsPassword(encodeResult.encrypted);
    setDecodePassword('');
    setTab('decode');
    notify(
      'info',
      'Loaded encoded PNG into Extractor',
      encodeResult.encrypted
        ? 'Enter the same AES-GCM password to decrypt and verify round-trip extraction.'
        : 'Click Extract Hidden Message to test round-trip decoding.'
    );
  };

  const handleSelectDecodeFile = (file: File | undefined) => {
    if (!file) return;
    setDecodeError(null);
    setDecodeResult(null);
    setDecodeNeedsPassword(false);
    if (file.type !== 'image/png' && !file.name.toLowerCase().endsWith('.png')) {
      const msg = 'Only lossless PNG images can carry intact LSB steganography payloads.';
      setDecodeError(msg);
      notify('error', 'Unsupported format', msg);
      return;
    }
    if (stegoPreviewUrl) URL.revokeObjectURL(stegoPreviewUrl);
    setStegoFile(file);
    setStegoPreviewUrl(URL.createObjectURL(file));
  };

  const handleDecode = async () => {
    if (!stegoFile) {
      setDecodeError('Upload an encoded PNG image first.');
      return;
    }
    setDecodeError(null);
    setDecodeLoading(true);
    try {
      const res = await decodeMessageFromPng(
        stegoFile,
        decodePassword.length > 0 ? decodePassword : undefined
      );
      setDecodeResult(res);
      setDecodeNeedsPassword(false);

      addScanRecord({
        moduleId: 'steganography',
        moduleName: 'Steganography Lab',
        target: `LSB Extract${res.encrypted ? ' (AES-GCM)' : ''}: ${stegoFile.name} (${res.width}×${res.height})`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: res.encrypted
          ? `Extracted and decrypted ${res.payloadBytes} bytes of AES-256-GCM payload from PNG pixels.`
          : `Extracted ${res.payloadBytes} bytes of hidden UTF-8 text locally from PNG pixels.`,
        findings: [
          res.encrypted
            ? `Verified CSFE signature and decrypted via Web Crypto AES-256-GCM (${res.payloadBytes}B)`
            : `Verified CipherSift header and extracted ${res.payloadBytes} bytes`,
          'Decoded message text and password omitted from history for privacy',
        ],
        modeTag: res.encrypted ? 'Real Web Crypto' : 'Canvas LSB',
      });

      notify(
        'success',
        res.encrypted ? 'Hidden message decrypted & extracted' : 'Hidden message extracted',
        `Recovered hidden payload cleanly (${res.payloadBytes} bytes).`
      );
    } catch (err) {
      if (err instanceof StegoPasswordRequiredError) {
        setDecodeNeedsPassword(true);
      }
      const message = err instanceof Error ? err.message : 'Extraction failed.';
      setDecodeError(message);
      setDecodeResult(null);
      notify('error', 'Extraction failed', message);
    } finally {
      setDecodeLoading(false);
    }
  };

  // -------------------------------------------------------------------------
  // Zero-Width Text Hiding Handlers
  // -------------------------------------------------------------------------

  const handleLoadZwSample = () => {
    setZwCoverText('The security briefing is scheduled for Thursday at 2:00 PM in Lab 4.');
    setZwSecretText('Authorization code: CS-9482-ALPHA');
    setZwEncodeError(null);
    setZwEncodeResult(null);
  };

  const handleZwEncode = async () => {
    setZwEncodeError(null);
    setZwEncodeLoading(true);
    try {
      const res = await encodeZeroWidthText(
        zwCoverText,
        zwSecretText,
        zwEncodePassword.length > 0 ? zwEncodePassword : undefined
      );
      setZwEncodeResult(res);

      addScanRecord({
        moduleId: 'steganography',
        moduleName: 'Steganography Lab',
        target: `Zero-Width Encode${res.encrypted ? ' (AES-GCM)' : ''} (${res.coverLength} visible chars)`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: `Embedded ${res.hiddenBytes} bytes as ${res.invisibleCharCount} invisible Unicode chars${res.encrypted ? ' with AES-256-GCM' : ''}.`,
        findings: [
          `Invisible characters injected: ${res.invisibleCharCount} (ZWSP / ZWNJ / ZWJ)`,
          res.encrypted
            ? 'Protected with client-side Web Crypto AES-256-GCM'
            : 'Plain UTF-8 zero-width bit encoding',
          'Secret payload omitted from history for privacy',
        ],
        modeTag: res.encrypted ? 'Real Web Crypto' : 'Canvas LSB',
      });

      notify(
        'success',
        'Zero-width text encoded',
        `Hid ${res.hiddenBytes} bytes inside ${res.coverLength} visible characters.`
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Zero-width encoding failed.';
      setZwEncodeError(message);
      notify('error', 'Encoding failed', message);
    } finally {
      setZwEncodeLoading(false);
    }
  };

  const handleSendZwToDecode = () => {
    if (!zwEncodeResult) return;
    setZwDecodeInput(zwEncodeResult.stegoText);
    setZwDecodeResult(null);
    setZwDecodeError(null);
    setZwDecodeNeedsPassword(zwEncodeResult.encrypted);
    setZwDecodePassword('');
    notify(
      'info',
      'Loaded into Zero-Width Decoder',
      zwEncodeResult.encrypted
        ? 'Enter the decryption password on the right to unlock the hidden text.'
        : 'Click Extract Hidden Text on the right to verify decoding.'
    );
  };

  const handleZwDecode = async () => {
    setZwDecodeError(null);
    setZwDecodeLoading(true);
    try {
      const res = await decodeZeroWidthText(
        zwDecodeInput,
        zwDecodePassword.length > 0 ? zwDecodePassword : undefined
      );
      setZwDecodeResult(res);
      setZwDecodeNeedsPassword(false);

      addScanRecord({
        moduleId: 'steganography',
        moduleName: 'Steganography Lab',
        target: `Zero-Width Extract${res.encrypted ? ' (AES-GCM)' : ''} (${res.invisibleCharCount} invisible chars)`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: `Decoded ${res.hiddenBytes} hidden bytes from invisible Unicode characters locally.`,
        findings: [
          `Detected ${res.invisibleCharCount} invisible zero-width characters`,
          res.encrypted ? 'Decrypted with Web Crypto AES-256-GCM' : 'Decoded plain UTF-8 zero-width stream',
          'Decoded message omitted from history for privacy',
        ],
        modeTag: res.encrypted ? 'Real Web Crypto' : 'Canvas LSB',
      });

      notify(
        'success',
        res.encrypted ? 'Hidden text decrypted & extracted' : 'Hidden text extracted',
        `Recovered ${res.hiddenBytes} bytes from invisible Unicode markers.`
      );
    } catch (err) {
      if (err instanceof StegoPasswordRequiredError) {
        setZwDecodeNeedsPassword(true);
      }
      const message = err instanceof Error ? err.message : 'Zero-width decoding failed.';
      setZwDecodeError(message);
      setZwDecodeResult(null);
      notify('error', 'Decoding failed', message);
    } finally {
      setZwDecodeLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Steganography Lab"
        description="Hide and extract secret messages inside lossless PNG pixels (Canvas LSB) or invisible Unicode text characters—with optional client-side Web Crypto AES-256-GCM password encryption."
        modeTag="Canvas LSB"
        honestScope="100% client-side execution via HTML5 Canvas, Unicode zero-width encoding, and native Web Crypto API (PBKDF2-HMAC-SHA256 + AES-256-GCM)."
      />

      <AlertBanner variant="info" title="100% Client-Side Steganography + Optional AES-256-GCM">
        All pixel manipulation, zero-width encoding, and <strong className="text-[#F4F4F5]">AES-256-GCM</strong>{' '}
        encryption execute strictly inside your browser using the native Web Crypto API. Supply a
        password to encrypt your secret before hiding it—passphrases and secret messages never leave
        your device.
      </AlertBanner>

      {/* Mode Switch Tabs */}
      <div className="inline-flex flex-wrap rounded-xl bg-vyra-card border border-vyra-border p-1 gap-1">
        <button
          type="button"
          onClick={() => setTab('encode')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'encode'
              ? 'bg-[#14b8a6] text-[#06090e] shadow-sm'
              : 'text-vyra-muted hover:text-vyra-text'
          }`}
        >
          <Lock className="h-3.5 w-3.5" />
          PNG Embed (Encode)
        </button>
        <button
          type="button"
          onClick={() => setTab('decode')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'decode'
              ? 'bg-[#14b8a6] text-[#06090e] shadow-sm'
              : 'text-vyra-muted hover:text-vyra-text'
          }`}
        >
          <Unlock className="h-3.5 w-3.5" />
          PNG Extract (Decode)
        </button>
        <button
          type="button"
          onClick={() => setTab('zero-width')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'zero-width'
              ? 'bg-[#14b8a6] text-[#06090e] shadow-sm'
              : 'text-vyra-muted hover:text-vyra-text'
          }`}
        >
          <Type className="h-3.5 w-3.5" />
          Zero-Width Text Hiding
        </button>
      </div>

      {/* TAB 1: PNG ENCODE */}
      {tab === 'encode' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Encode Form */}
          <Card className="lg:col-span-6 space-y-4">
            <CardHeader
              title="1. Cover PNG, Secret Payload & Optional Password"
              description="Format: 4-byte CipherSift header (CSFT plain / CSFE AES-GCM) + 32-bit length + RGB LSBs"
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={handleGenerateSampleCover}
                  icon={<Sparkles className="h-3.5 w-3.5" />}
                >
                  Generate Sample PNG
                </Button>
              }
            />

            <input
              ref={encodeInputRef}
              type="file"
              accept="image/png,.png"
              className="hidden"
              onChange={(e) => handleSelectCoverFile(e.target.files?.[0])}
            />

            <button
              type="button"
              onClick={() => encodeInputRef.current?.click()}
              className="w-full rounded-xl border-2 border-dashed border-vyra-border hover:border-[#14b8a6]/50 bg-vyra-bg/60 p-6 text-center transition-colors"
            >
              <Upload className="h-6 w-6 text-[#2dd4bf] mx-auto mb-2" />
              <p className="text-xs font-semibold text-vyra-text">
                {coverFile ? coverFile.name : 'Click to upload a lossless PNG cover image'}
              </p>
              <p className="text-[11px] text-vyra-muted mt-1">
                {coverFile && coverDims
                  ? `${coverDims.width} × ${coverDims.height} px · ${formatBytes(coverFile.size)} · Max ${formatBytes(coverDims.maxPayloadBytes)} payload`
                  : 'PNG only · Max 25 MB · Stays 100% in browser'}
              </p>
            </button>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-vyra-muted">Secret Message</label>
                <span
                  className={`text-[11px] font-mono ${
                    coverDims && effectivePayloadBytes > coverDims.maxPayloadBytes
                      ? 'text-[#EF4444] font-semibold'
                      : 'text-vyra-muted'
                  }`}
                >
                  {effectivePayloadBytes} bytes
                  {encodePassword.length > 0 && secretByteLength > 0 ? ' (incl. 45B AES-GCM)' : ''}
                  {coverDims ? ` / ${coverDims.maxPayloadBytes} bytes (${capacityPercent}%)` : ''}
                </span>
              </div>
              <textarea
                rows={4}
                value={secretText}
                onChange={(e) => {
                  setSecretText(e.target.value);
                  setEncodeError(null);
                }}
                placeholder="Enter secret text to hide inside the PNG pixels..."
                className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
              />
              {coverDims && (
                <div className="h-1.5 w-full rounded-full bg-vyra-bg overflow-hidden border border-vyra-border">
                  <div
                    className={`h-full transition-all ${
                      effectivePayloadBytes > coverDims.maxPayloadBytes ? 'bg-[#EF4444]' : 'bg-[#14b8a6]'
                    }`}
                    style={{ width: `${Math.min(100, capacityPercent)}%` }}
                  />
                </div>
              )}
            </div>

            {/* Optional AES-256-GCM Password Input */}
            <div className="rounded-xl bg-vyra-bg/70 border border-vyra-border p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <label className="text-xs font-semibold text-vyra-text flex items-center gap-1.5">
                  <KeyRound className="h-3.5 w-3.5 text-[#2dd4bf]" />
                  Optional AES-256-GCM Encryption Password
                </label>
                {encodePassword.length > 0 ? (
                  <PillBadge variant="success">
                    <ShieldCheck className="h-3 w-3" /> AES-GCM Active
                  </PillBadge>
                ) : (
                  <PillBadge variant="neutral">Unencrypted</PillBadge>
                )}
              </div>
              <div className="relative">
                <input
                  type={showEncodePassword ? 'text' : 'password'}
                  value={encodePassword}
                  onChange={(e) => setEncodePassword(e.target.value)}
                  placeholder="Leave blank for plain LSB, or enter password to encrypt via Web Crypto..."
                  className="w-full h-9 pl-3 pr-9 rounded-lg bg-[#06090e] border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                />
                <button
                  type="button"
                  onClick={() => setShowEncodePassword((v) => !v)}
                  aria-label={showEncodePassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-vyra-muted hover:text-vyra-text"
                >
                  {showEncodePassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              </div>
              {encodePassword.length > 0 && (
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-vyra-muted">PBKDF2-HMAC-SHA256 (250k iter) + AES-256-GCM</span>
                    <span className="font-semibold" style={{ color: encodePasswordStrength.color }}>
                      {encodePasswordStrength.label}
                    </span>
                  </div>
                  <div className="h-1 w-full rounded-full bg-[#0d141c] overflow-hidden">
                    <div
                      className="h-full transition-all"
                      style={{
                        width: `${encodePasswordStrength.score}%`,
                        backgroundColor: encodePasswordStrength.color,
                      }}
                    />
                  </div>
                </div>
              )}
            </div>

            {encodeError && <AlertBanner variant="critical">{encodeError}</AlertBanner>}

            <div className="flex flex-wrap gap-2.5">
              <Button
                variant="primary"
                loading={encodeLoading}
                onClick={handleEncode}
                icon={<Lock className="h-4 w-4" />}
              >
                {encodePassword.length > 0 ? 'Encrypt & Embed into PNG' : 'Embed into PNG'}
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setCoverFile(null);
                  setCoverDims(null);
                  setCoverPreviewUrl(null);
                  setSecretText('');
                  setEncodePassword('');
                  setEncodeResult(null);
                  setEncodeError(null);
                  if (encodeInputRef.current) encodeInputRef.current.value = '';
                }}
                icon={<Eraser className="h-4 w-4" />}
              >
                Clear
              </Button>
            </div>
          </Card>

          {/* Visual Comparison & Download */}
          <Card className="lg:col-span-6 space-y-4">
            <CardHeader
              title="2. Visual Preview & Encoded Output"
              description="Original vs LSB-encoded PNG comparison"
              action={
                encodeResult && (
                  <div className="flex items-center gap-1.5">
                    {encodeResult.encrypted && (
                      <PillBadge variant="accent">AES-256-GCM</PillBadge>
                    )}
                    <PillBadge variant="success">Encoded</PillBadge>
                  </div>
                )
              }
            />

            {!coverPreviewUrl ? (
              <EmptyState
                icon={<ImageIcon className="h-5 w-5" />}
                title="No Cover Image Loaded"
                description="Upload a PNG or click Generate Sample PNG to preview original and LSB-encoded outputs side by side."
              />
            ) : (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3 space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-semibold text-vyra-text">Original PNG</span>
                      <span className="font-mono text-vyra-muted">
                        {coverFile ? formatBytes(coverFile.size) : ''}
                      </span>
                    </div>
                    <img
                      src={coverPreviewUrl}
                      alt="Original cover"
                      className="w-full h-44 object-contain rounded-lg bg-[#06090e]"
                    />
                    {coverDims && (
                      <p className="text-[11px] font-mono text-vyra-muted text-center">
                        {coverDims.width} × {coverDims.height} px
                      </p>
                    )}
                  </div>

                  <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3 space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-semibold text-vyra-text">Encoded PNG</span>
                      <span className="font-mono text-vyra-muted">
                        {encodeResult ? formatBytes(encodeResult.encodedFileSize) : 'Pending'}
                      </span>
                    </div>
                    {encodeResult ? (
                      <>
                        <img
                          src={encodeResult.dataUrl}
                          alt="Encoded steganography output"
                          className="w-full h-44 object-contain rounded-lg bg-[#06090e]"
                        />
                        <p className="text-[11px] font-mono text-[#22C55E] text-center">
                          {encodeResult.payloadBytes} bytes embedded
                          {encodeResult.encrypted ? ' (AES-256-GCM)' : ''}
                        </p>
                      </>
                    ) : (
                      <div className="w-full h-44 rounded-lg bg-[#06090e] border border-dashed border-vyra-border flex items-center justify-center text-[11px] text-vyra-muted px-4 text-center">
                        Run Embed into PNG to generate stego image
                      </div>
                    )}
                  </div>
                </div>

                {encodeResult && (
                  <div className="flex flex-wrap gap-2.5">
                    <Button
                      variant="primary"
                      onClick={handleDownloadEncoded}
                      icon={<Download className="h-4 w-4" />}
                    >
                      Download Encoded PNG
                    </Button>
                    <Button
                      variant="secondary"
                      onClick={handleSendEncodedToDecode}
                      icon={<Unlock className="h-4 w-4" />}
                    >
                      Verify in Extractor Tab
                    </Button>
                  </div>
                )}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 2: PNG DECODE */}
      {tab === 'decode' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Decode Upload */}
          <Card className="lg:col-span-5 space-y-4">
            <CardHeader
              title="1. Upload Encoded PNG"
              description="Select a PNG encoded by CipherSift to extract (and decrypt) hidden LSB data"
            />
            <input
              ref={decodeInputRef}
              type="file"
              accept="image/png,.png"
              className="hidden"
              onChange={(e) => handleSelectDecodeFile(e.target.files?.[0])}
            />
            <button
              type="button"
              onClick={() => decodeInputRef.current?.click()}
              className="w-full rounded-xl border-2 border-dashed border-vyra-border hover:border-[#14b8a6]/50 bg-vyra-bg/60 p-6 text-center transition-colors"
            >
              <Upload className="h-6 w-6 text-[#2dd4bf] mx-auto mb-2" />
              <p className="text-xs font-semibold text-vyra-text">
                {stegoFile ? stegoFile.name : 'Click to upload encoded PNG'}
              </p>
              <p className="text-[11px] text-vyra-muted mt-1">
                {stegoFile ? formatBytes(stegoFile.size) : 'Lossless PNG only'}
              </p>
            </button>

            {stegoPreviewUrl && (
              <img
                src={stegoPreviewUrl}
                alt="Stego preview"
                className="w-full h-44 object-contain rounded-xl bg-vyra-bg border border-vyra-border p-2"
              />
            )}

            {/* Decryption Password Input */}
            <div
              className={`rounded-xl bg-vyra-bg/70 border p-3.5 space-y-2 transition-colors ${
                decodeNeedsPassword ? 'border-[#14b8a6]' : 'border-vyra-border'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <label className="text-xs font-semibold text-vyra-text flex items-center gap-1.5">
                  <KeyRound className="h-3.5 w-3.5 text-[#2dd4bf]" />
                  Decryption Password
                </label>
                {decodeNeedsPassword ? (
                  <PillBadge variant="accent">Password Required</PillBadge>
                ) : (
                  <PillBadge variant="neutral">If Encrypted</PillBadge>
                )}
              </div>
              <div className="relative">
                <input
                  type={showDecodePassword ? 'text' : 'password'}
                  value={decodePassword}
                  onChange={(e) => {
                    setDecodePassword(e.target.value);
                    if (decodeError) setDecodeError(null);
                  }}
                  placeholder="Enter password if the PNG was AES-GCM encrypted..."
                  className="w-full h-9 pl-3 pr-9 rounded-lg bg-[#06090e] border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                />
                <button
                  type="button"
                  onClick={() => setShowDecodePassword((v) => !v)}
                  aria-label={showDecodePassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-vyra-muted hover:text-vyra-text"
                >
                  {showDecodePassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>

            {decodeError && <AlertBanner variant="critical">{decodeError}</AlertBanner>}

            <div className="flex gap-2.5">
              <Button
                variant="primary"
                loading={decodeLoading}
                onClick={handleDecode}
                icon={<Unlock className="h-4 w-4" />}
              >
                Extract Hidden Message
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setStegoFile(null);
                  setStegoPreviewUrl(null);
                  setDecodePassword('');
                  setDecodeNeedsPassword(false);
                  setDecodeResult(null);
                  setDecodeError(null);
                  if (decodeInputRef.current) decodeInputRef.current.value = '';
                }}
                icon={<Eraser className="h-4 w-4" />}
              >
                Clear
              </Button>
            </div>
          </Card>

          {/* Decoded Output */}
          <Card className="lg:col-span-7 space-y-4">
            <CardHeader
              title="2. Extracted Payload Output"
              description="Decoded UTF-8 text recovered from image RGB least significant bits"
              action={
                decodeResult && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={async () => {
                      const ok = await copyToClipboard(decodeResult.message);
                      notify(ok ? 'success' : 'error', ok ? 'Decoded text copied' : 'Copy failed');
                    }}
                    icon={<Copy className="h-3.5 w-3.5" />}
                  >
                    Copy Text
                  </Button>
                )
              }
            />

            {!decodeResult ? (
              <EmptyState
                icon={<Unlock className="h-5 w-5" />}
                title="No Hidden Payload Extracted Yet"
                description="Upload an encoded PNG on the left (enter the password if encrypted) and click Extract Hidden Message."
              />
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  <PillBadge variant="success">CipherSift Signature Valid</PillBadge>
                  {decodeResult.encrypted && (
                    <PillBadge variant="accent">
                      <ShieldCheck className="h-3 w-3" /> AES-256-GCM Decrypted
                    </PillBadge>
                  )}
                  <PillBadge variant="neutral">{decodeResult.payloadBytes} bytes recovered</PillBadge>
                  <PillBadge variant="neutral">
                    {decodeResult.width} × {decodeResult.height} px
                  </PillBadge>
                </div>
                <pre className="w-full min-h-[180px] max-h-80 overflow-auto rounded-xl bg-vyra-bg border border-vyra-border p-4 text-xs font-mono text-vyra-text whitespace-pre-wrap break-words">
                  {decodeResult.message}
                </pre>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 3: ZERO-WIDTH TEXT HIDING */}
      {tab === 'zero-width' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Zero-Width Encoder */}
          <Card className="lg:col-span-6 space-y-4">
            <CardHeader
              title="1. Hide Secret in Cover Text"
              description="Encodes bits into invisible Unicode characters (U+200B, U+200C, U+200D) inside ordinary text"
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={handleLoadZwSample}
                  icon={<Sparkles className="h-3.5 w-3.5" />}
                >
                  Load Sample
                </Button>
              }
            />

            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Visible Cover Text
                </label>
                <textarea
                  rows={3}
                  value={zwCoverText}
                  onChange={(e) => {
                    setZwCoverText(e.target.value);
                    setZwEncodeError(null);
                  }}
                  placeholder="Enter innocent-looking cover text (e.g., meeting reminder or status update)..."
                  className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3 text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Hidden Secret Message
                </label>
                <textarea
                  rows={3}
                  value={zwSecretText}
                  onChange={(e) => {
                    setZwSecretText(e.target.value);
                    setZwEncodeError(null);
                  }}
                  placeholder="Enter the secret text to weave invisibly into the cover text..."
                  className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3 text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
                />
              </div>

              <div className="rounded-xl bg-vyra-bg/70 border border-vyra-border p-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <label className="text-xs font-semibold text-vyra-text flex items-center gap-1.5">
                    <KeyRound className="h-3.5 w-3.5 text-[#2dd4bf]" />
                    Optional AES-256-GCM Password
                  </label>
                  {zwEncodePassword.length > 0 ? (
                    <PillBadge variant="success">AES-GCM Active</PillBadge>
                  ) : (
                    <PillBadge variant="neutral">Optional</PillBadge>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showZwEncodePassword ? 'text' : 'password'}
                    value={zwEncodePassword}
                    onChange={(e) => setZwEncodePassword(e.target.value)}
                    placeholder="Optional password to encrypt before zero-width encoding..."
                    className="w-full h-9 pl-3 pr-9 rounded-lg bg-[#06090e] border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowZwEncodePassword((v) => !v)}
                    aria-label={showZwEncodePassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-vyra-muted hover:text-vyra-text"
                  >
                    {showZwEncodePassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>
            </div>

            {zwEncodeError && <AlertBanner variant="critical">{zwEncodeError}</AlertBanner>}

            <div className="flex flex-wrap gap-2.5">
              <Button
                variant="primary"
                loading={zwEncodeLoading}
                onClick={handleZwEncode}
                icon={<Lock className="h-4 w-4" />}
              >
                Encode Zero-Width Text
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setZwCoverText('');
                  setZwSecretText('');
                  setZwEncodePassword('');
                  setZwEncodeResult(null);
                  setZwEncodeError(null);
                  setZwShowMarkers(false);
                }}
                icon={<Eraser className="h-4 w-4" />}
              >
                Clear
              </Button>
            </div>

            {zwEncodeResult && (
              <div className="rounded-xl bg-vyra-bg border border-[#22C55E]/35 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <PillBadge variant="success">Encoded</PillBadge>
                    {zwEncodeResult.encrypted && <PillBadge variant="accent">AES-256-GCM</PillBadge>}
                    <PillBadge variant="neutral">
                      {zwEncodeResult.coverLength} visible + {zwEncodeResult.invisibleCharCount} invisible chars
                    </PillBadge>
                  </div>
                  <button
                    type="button"
                    onClick={() => setZwShowMarkers((v) => !v)}
                    className="text-[11px] font-mono text-[#2dd4bf] hover:underline"
                  >
                    {zwShowMarkers ? 'Hide Markers' : 'Inspect Invisible Chars'}
                  </button>
                </div>

                <div className="rounded-lg bg-[#06090e] border border-vyra-border p-3 text-xs text-vyra-text break-all font-mono">
                  {zwShowMarkers
                    ? visualizeZeroWidthChars(zwEncodeResult.stegoText)
                    : zwEncodeResult.stegoText}
                </div>

                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={async () => {
                      const ok = await copyToClipboard(zwEncodeResult.stegoText);
                      notify(
                        ok ? 'success' : 'error',
                        ok ? 'Stego text copied' : 'Copy failed',
                        ok ? 'Includes all invisible zero-width characters.' : undefined
                      );
                    }}
                    icon={<Copy className="h-3.5 w-3.5" />}
                  >
                    Copy Encoded Text
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={handleSendZwToDecode}
                    icon={<ArrowRight className="h-3.5 w-3.5" />}
                  >
                    Send to Decoder
                  </Button>
                </div>
              </div>
            )}
          </Card>

          {/* Zero-Width Decoder */}
          <Card className="lg:col-span-6 space-y-4">
            <CardHeader
              title="2. Decode Zero-Width Text"
              description="Paste carrier text containing invisible Unicode characters to recover the hidden payload"
            />

            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Carrier Text with Hidden Payload
                </label>
                <textarea
                  rows={4}
                  value={zwDecodeInput}
                  onChange={(e) => {
                    setZwDecodeInput(e.target.value);
                    setZwDecodeError(null);
                  }}
                  placeholder="Paste text encoded with zero-width characters..."
                  className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3 text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
                />
              </div>

              <div
                className={`rounded-xl bg-vyra-bg/70 border p-3 space-y-2 transition-colors ${
                  zwDecodeNeedsPassword ? 'border-[#14b8a6]' : 'border-vyra-border'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <label className="text-xs font-semibold text-vyra-text flex items-center gap-1.5">
                    <KeyRound className="h-3.5 w-3.5 text-[#2dd4bf]" />
                    Decryption Password
                  </label>
                  {zwDecodeNeedsPassword ? (
                    <PillBadge variant="accent">Password Required</PillBadge>
                  ) : (
                    <PillBadge variant="neutral">If Encrypted</PillBadge>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showZwDecodePassword ? 'text' : 'password'}
                    value={zwDecodePassword}
                    onChange={(e) => {
                      setZwDecodePassword(e.target.value);
                      if (zwDecodeError) setZwDecodeError(null);
                    }}
                    placeholder="Enter password if the hidden zero-width payload is encrypted..."
                    className="w-full h-9 pl-3 pr-9 rounded-lg bg-[#06090e] border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowZwDecodePassword((v) => !v)}
                    aria-label={showZwDecodePassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-vyra-muted hover:text-vyra-text"
                  >
                    {showZwDecodePassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>
            </div>

            {zwDecodeError && <AlertBanner variant="critical">{zwDecodeError}</AlertBanner>}

            <div className="flex flex-wrap gap-2.5">
              <Button
                variant="primary"
                loading={zwDecodeLoading}
                onClick={handleZwDecode}
                icon={<Unlock className="h-4 w-4" />}
              >
                Extract Hidden Text
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setZwDecodeInput('');
                  setZwDecodePassword('');
                  setZwDecodeNeedsPassword(false);
                  setZwDecodeResult(null);
                  setZwDecodeError(null);
                }}
                icon={<Eraser className="h-4 w-4" />}
              >
                Clear
              </Button>
            </div>

            {!zwDecodeResult ? (
              <EmptyState
                icon={<Type className="h-5 w-5" />}
                title="No Hidden Text Extracted Yet"
                description="Encode a sample on the left and click Send to Decoder, or paste zero-width encoded text above."
              />
            ) : (
              <div className="rounded-xl bg-vyra-bg border border-[#22C55E]/35 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    <PillBadge variant="success">Zero-Width Valid</PillBadge>
                    {zwDecodeResult.encrypted && (
                      <PillBadge variant="accent">
                        <ShieldCheck className="h-3 w-3" /> AES-256-GCM Decrypted
                      </PillBadge>
                    )}
                    <PillBadge variant="neutral">{zwDecodeResult.hiddenBytes} bytes</PillBadge>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={async () => {
                      const ok = await copyToClipboard(zwDecodeResult.message);
                      notify(ok ? 'success' : 'error', ok ? 'Decoded text copied' : 'Copy failed');
                    }}
                    icon={<Copy className="h-3.5 w-3.5" />}
                  >
                    Copy Secret
                  </Button>
                </div>
                <pre className="w-full min-h-[100px] max-h-60 overflow-auto rounded-lg bg-[#06090e] border border-vyra-border p-3 text-xs font-mono text-vyra-text whitespace-pre-wrap break-words">
                  {zwDecodeResult.message}
                </pre>
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
