import React, { useRef, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Download,
  Eraser,
  FileText,
  Fingerprint,
  Info,
  Scale,
  Upload,
  XCircle,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { PageHeader } from '../components/common/PageHeader';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import {
  buildHashReportText,
  compareSha256Hashes,
  HashResult,
  sha256File,
  sha256Text,
} from '../services/hashing';
import { copyToClipboard, downloadTextFile, formatBytes } from '../utils/formatters';

export function HashGenerator() {
  const { addScanRecord } = useAppContext();
  const { notify } = useToast();

  const [mode, setMode] = useState<'text' | 'file'>('text');
  const [textInput, setTextInput] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uppercase, setUppercase] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<HashResult | null>(null);

  // Hash comparator state
  const [compareHashA, setCompareHashA] = useState('');
  const [compareHashB, setCompareHashB] = useState('');
  const [comparison, setComparison] = useState<{
    valid: boolean;
    match: boolean;
    error?: string;
  } | null>(null);

  const fileRef = useRef<HTMLInputElement>(null);

  const handleHashText = async () => {
    if (!textInput) {
      setError('Enter text to hash.');
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await sha256Text(textInput);
      setResult(res);
      setCompareHashA(res.digestHex);

      // Privacy: never log raw text input into Scan History
      addScanRecord({
        moduleId: 'hash',
        moduleName: 'SHA-256 Hash Generator',
        target: `Text payload (${res.byteLength} bytes)`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: `Computed SHA-256 digest in ${res.durationMs} ms via native Web Crypto API.`,
        findings: [
          `Digest prefix: ${res.digestHex.slice(0, 16)}…`,
          'Input text was not stored in local history',
        ],
        modeTag: 'Real Web Crypto',
      });

      notify('success', 'SHA-256 digest generated', `Computed in ${res.durationMs} ms.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Hashing failed.';
      setError(msg);
      notify('error', 'Hashing error', msg);
    } finally {
      setLoading(false);
    }
  };

  const handleHashFile = async (file: File | undefined) => {
    if (!file) return;
    setSelectedFile(file);
    setError(null);
    setLoading(true);
    try {
      const res = await sha256File(file);
      setResult(res);
      setCompareHashA(res.digestHex);

      addScanRecord({
        moduleId: 'hash',
        moduleName: 'SHA-256 Hash Generator',
        target: `${file.name} (${formatBytes(file.size)})`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: `Computed local file SHA-256 digest in ${res.durationMs} ms without uploading.`,
        findings: [
          `File size: ${formatBytes(file.size)}`,
          `SHA-256: ${res.digestHex.slice(0, 24)}…`,
        ],
        modeTag: 'Real Web Crypto',
      });

      notify('success', 'File SHA-256 computed', `${file.name} hashed locally.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'File hashing failed.';
      setError(msg);
      notify('error', 'File hash error', msg);
    } finally {
      setLoading(false);
    }
  };

  const handleCompare = () => {
    const res = compareSha256Hashes(compareHashA, compareHashB);
    setComparison(res);
    if (!res.valid) {
      notify('error', 'Invalid hash comparison', res.error);
    } else if (res.match) {
      notify('success', 'Integrity Verified: MATCH', 'Both SHA-256 digests are identical.');
    } else {
      notify('warning', 'Integrity Mismatch', 'The two SHA-256 digests do not match.');
    }
  };

  const displayedDigest = result
    ? uppercase
      ? result.digestHex.toUpperCase()
      : result.digestHex
    : '';

  return (
    <div className="space-y-6">
      <PageHeader
        title="SHA-256 Hash Generator"
        description="Compute cryptographic SHA-256 digests for text or local files using the native Web Crypto API and verify checksum integrity."
        modeTag="Real Web Crypto"
        honestScope="Uses hardware-accelerated browser crypto.subtle.digest('SHA-256'). Files are read locally in memory and never uploaded."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Hash Input Card */}
        <Card className="lg:col-span-7 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex rounded-xl bg-vyra-bg border border-vyra-border p-1">
              <button
                type="button"
                onClick={() => {
                  setMode('text');
                  setError(null);
                }}
                className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                  mode === 'text' ? 'bg-[#14b8a6] text-[#06090e] font-semibold' : 'text-vyra-muted hover:text-vyra-text'
                }`}
              >
                <FileText className="h-3.5 w-3.5" />
                Text Input
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('file');
                  setError(null);
                }}
                className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                  mode === 'file' ? 'bg-[#14b8a6] text-[#06090e] font-semibold' : 'text-vyra-muted hover:text-vyra-text'
                }`}
              >
                <Upload className="h-3.5 w-3.5" />
                Local File
              </button>
            </div>

            <label className="inline-flex items-center gap-2 text-xs text-vyra-muted cursor-pointer">
              <input
                type="checkbox"
                checked={uppercase}
                onChange={(e) => setUppercase(e.target.checked)}
                className="h-3.5 w-3.5 accent-[#14b8a6]"
              />
              Uppercase Hex
            </label>
          </div>

          {mode === 'text' ? (
            <div className="space-y-3">
              <textarea
                rows={6}
                value={textInput}
                onChange={(e) => {
                  setTextInput(e.target.value);
                  setError(null);
                }}
                placeholder="Enter text, configuration, or artifact content to compute its SHA-256 digest..."
                className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  loading={loading}
                  onClick={handleHashText}
                  icon={<Fingerprint className="h-4 w-4" />}
                >
                  Generate SHA-256
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => {
                    setTextInput('');
                    setResult(null);
                    setError(null);
                  }}
                  icon={<Eraser className="h-4 w-4" />}
                >
                  Clear
                </Button>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <input
                ref={fileRef}
                type="file"
                className="hidden"
                onChange={(e) => handleHashFile(e.target.files?.[0])}
              />
              <button
                type="button"
                onClick={() => fileRef.current?.click()}
                className="w-full rounded-xl border-2 border-dashed border-vyra-border hover:border-[#14b8a6]/50 bg-vyra-bg/60 p-8 text-center transition-colors"
              >
                <Upload className="h-6 w-6 text-[#2dd4bf] mx-auto mb-2" />
                <p className="text-xs font-semibold text-vyra-text">
                  {selectedFile ? selectedFile.name : 'Select any local file to hash via Web Crypto API'}
                </p>
                <p className="text-[11px] text-vyra-muted mt-1">
                  {selectedFile
                    ? `${formatBytes(selectedFile.size)} · Hashed locally in browser`
                    : 'Zero uploads · Processed via File.arrayBuffer() + SubtleCrypto'}
                </p>
              </button>
              {selectedFile && (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setSelectedFile(null);
                    setResult(null);
                    if (fileRef.current) fileRef.current.value = '';
                  }}
                  icon={<Eraser className="h-3.5 w-3.5" />}
                >
                  Clear Selected File
                </Button>
              )}
            </div>
          )}

          {error && <AlertBanner variant="critical">{error}</AlertBanner>}

          {/* Digest Display */}
          {result && (
            <div className="rounded-xl bg-vyra-bg border border-[#14b8a6]/35 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <PillBadge variant="success">SHA-256 (256-bit)</PillBadge>
                  <span className="text-[11px] font-mono text-vyra-muted">
                    {formatBytes(result.byteLength)} · {result.durationMs} ms
                  </span>
                </div>
                <div className="flex gap-1.5">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={async () => {
                      const ok = await copyToClipboard(displayedDigest);
                      notify(ok ? 'success' : 'error', ok ? 'SHA-256 digest copied' : 'Copy failed');
                    }}
                    icon={<Copy className="h-3.5 w-3.5" />}
                  >
                    Copy Digest
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      downloadTextFile(
                        `ciphersift-sha256-report-${Date.now()}.txt`,
                        buildHashReportText(result, uppercase)
                      );
                      notify('success', 'Hash report downloaded');
                    }}
                    icon={<Download className="h-3.5 w-3.5" />}
                  >
                    Report
                  </Button>
                </div>
              </div>
              <div className="rounded-lg bg-[#06090e] border border-vyra-border p-3 font-mono text-xs sm:text-sm text-[#2dd4bf] break-all select-all">
                {displayedDigest}
              </div>
            </div>
          )}
        </Card>

        {/* Integrity Verification / Hash Comparator */}
        <Card className="lg:col-span-5 space-y-4">
          <CardHeader
            title="File & Hash Integrity Verification"
            description="Compare two 64-character SHA-256 hexadecimal digests"
            action={<Scale className="h-4 w-4 text-[#2dd4bf]" />}
          />

          <div className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1">
                Computed / Primary SHA-256 Digest
              </label>
              <input
                type="text"
                value={compareHashA}
                onChange={(e) => {
                  setCompareHashA(e.target.value);
                  setComparison(null);
                }}
                placeholder="64-character hex digest..."
                className="w-full h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1">
                Expected / Reference SHA-256 Digest
              </label>
              <input
                type="text"
                value={compareHashB}
                onChange={(e) => {
                  setCompareHashB(e.target.value);
                  setComparison(null);
                }}
                placeholder="Paste official checksum to verify against..."
                className="w-full h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
              />
            </div>

            <div className="flex gap-2">
              <Button variant="primary" size="sm" onClick={handleCompare}>
                Compare Hashes
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setCompareHashA('');
                  setCompareHashB('');
                  setComparison(null);
                }}
              >
                Clear
              </Button>
            </div>

            {comparison && (
              <div className="pt-1">
                {!comparison.valid ? (
                  <AlertBanner variant="critical">{comparison.error}</AlertBanner>
                ) : comparison.match ? (
                  <div className="rounded-xl bg-[#22C55E]/10 border border-[#22C55E]/35 p-3.5 flex items-center gap-3">
                    <CheckCircle2 className="h-5 w-5 text-[#22C55E] shrink-0" />
                    <div className="text-xs">
                      <p className="font-semibold text-[#22C55E]">MATCH — Integrity Verified</p>
                      <p className="text-vyra-muted mt-0.5">
                        Both SHA-256 digests are bit-for-bit identical.
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/35 p-3.5 flex items-center gap-3">
                    <XCircle className="h-5 w-5 text-[#EF4444] shrink-0" />
                    <div className="text-xs">
                      <p className="font-semibold text-[#EF4444]">MISMATCH — Digests Differ</p>
                      <p className="text-vyra-muted mt-0.5">
                        The computed digest does not match the reference checksum. File or text may
                        have been modified or corrupted.
                      </p>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Hashing vs Encryption Educational Card */}
      <Card>
        <CardHeader
          title="Hashing vs. Encryption — Why SHA-256 Cannot Be Decrypted"
          description="Fundamental cryptographic distinction"
          action={<Info className="h-4 w-4 text-[#2dd4bf]" />}
        />
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-1.5">
            <p className="font-semibold text-vyra-text">SHA-256 (One-Way Cryptographic Hash)</p>
            <p className="text-vyra-muted leading-relaxed">
              Deterministically compresses arbitrary-length input into a fixed 256-bit fingerprint.
              It is mathematically <strong className="text-vyra-text">one-way (preimage-resistant)</strong>—there
              is no key and no decryption algorithm. Used for file integrity verification, digital
              signatures, and tamper detection.
            </p>
          </div>
          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-1.5">
            <p className="font-semibold text-vyra-text">AES-256-GCM (Two-Way Authenticated Encryption)</p>
            <p className="text-vyra-muted leading-relaxed">
              Reversibly transforms plaintext into ciphertext using a secret key so authorized parties
              with the key can recover the original message. Use CipherSift&apos;s{' '}
              <strong className="text-[#2dd4bf]">Encryption Lab</strong> when confidentiality and
              decryption are required.
            </p>
          </div>
        </div>
      </Card>
    </div>
  );
}
