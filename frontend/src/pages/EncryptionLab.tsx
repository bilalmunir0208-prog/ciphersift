import React, { useMemo, useState } from 'react';
import {
  ArrowRightLeft,
  Copy,
  Eraser,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { EmptyState } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import {
  DecryptionResult,
  decryptTextAesGcm,
  EncryptionResult,
  encryptTextAesGcm,
  evaluatePasswordStrength,
} from '../services/encryption';
import { copyToClipboard } from '../utils/formatters';

export function EncryptionLab() {
  const { addScanRecord } = useAppContext();
  const { notify } = useToast();

  const [tab, setTab] = useState<'encrypt' | 'decrypt'>('encrypt');

  // Encrypt state
  const [plaintext, setPlaintext] = useState('');
  const [encPassword, setEncPassword] = useState('');
  const [showEncPwd, setShowEncPwd] = useState(false);
  const [encLoading, setEncLoading] = useState(false);
  const [encError, setEncError] = useState<string | null>(null);
  const [encResult, setEncResult] = useState<EncryptionResult | null>(null);

  // Decrypt state
  const [ciphertextInput, setCiphertextInput] = useState('');
  const [decPassword, setDecPassword] = useState('');
  const [showDecPwd, setShowDecPwd] = useState(false);
  const [decLoading, setDecLoading] = useState(false);
  const [decError, setDecError] = useState<string | null>(null);
  const [decResult, setDecResult] = useState<DecryptionResult | null>(null);

  const pwdStrength = useMemo(() => evaluatePasswordStrength(encPassword), [encPassword]);

  const handleEncrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    setEncError(null);
    setEncLoading(true);
    try {
      const res = await encryptTextAesGcm(plaintext, encPassword);
      setEncResult(res);

      // Privacy: NEVER log password, plaintext, or key material
      addScanRecord({
        moduleId: 'encryption',
        moduleName: 'Encryption & Decryption Lab',
        target: `AES-256-GCM Encrypt (${res.plaintextBytes} B → ${res.ciphertextBytes} B)`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: `Authenticated AES-256-GCM encryption completed locally in ${res.durationMs} ms.`,
        findings: [
          `KDF: ${res.kdf} (${res.iterations.toLocaleString()} iterations)`,
          'Fresh 16-byte CSPRNG salt + 12-byte random IV generated',
          'Password and plaintext excluded from history & console',
        ],
        modeTag: 'Real Web Crypto',
      });

      notify('success', 'Encrypted with AES-256-GCM', `Derived key via PBKDF2 in ${res.durationMs} ms.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Encryption failed.';
      setEncError(msg);
      notify('error', 'Encryption error', msg);
    } finally {
      setEncLoading(false);
    }
  };

  const handleDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    setDecError(null);
    setDecResult(null);
    setDecLoading(true);
    try {
      const res = await decryptTextAesGcm(ciphertextInput, decPassword);
      setDecResult(res);

      addScanRecord({
        moduleId: 'encryption',
        moduleName: 'Encryption & Decryption Lab',
        target: `AES-256-GCM Decrypt (Auth Tag Verified)`,
        riskScore: 0,
        classification: 'Safe',
        status: 'Completed',
        summary: `Authenticated AES-256-GCM decryption succeeded locally in ${res.durationMs} ms.`,
        findings: [
          'GCM 128-bit authentication tag verified intact',
          'Plaintext and passphrase never persisted',
        ],
        modeTag: 'Real Web Crypto',
      });

      notify('success', 'Decryption successful', 'AES-GCM authentication tag verified.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Decryption failed.';
      setDecError(msg);
      notify('error', 'Decryption failed', msg);
    } finally {
      setDecLoading(false);
    }
  };

  const handleSendToDecrypt = () => {
    if (!encResult) return;
    setCiphertextInput(encResult.ciphertextBase64);
    setDecPassword('');
    setDecResult(null);
    setDecError(null);
    setTab('decrypt');
    notify('info', 'Ciphertext loaded in Decrypt tab', 'Enter your password to verify round-trip decryption.');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Encryption & Decryption Lab"
        description="Real client-side authenticated encryption using Web Crypto API: PBKDF2-HMAC-SHA256 key derivation + AES-256-GCM."
        modeTag="Real Web Crypto"
        honestScope="Generates fresh CSPRNG 16-byte salt and 12-byte IV per operation. Passwords and keys are never stored or transmitted."
      />

      <AlertBanner variant="success" title="Cryptographic Specification (100% In-Browser)">
        Wire format: <code className="font-mono text-[#F4F4F5]">Base64( [0x01 version] || [16B Salt] || [12B IV] || [AES-256-GCM Ciphertext + 16B Auth Tag] )</code>.
        Key derivation runs <strong className="text-[#F4F4F5]">250,000 PBKDF2-HMAC-SHA256 iterations</strong> locally via{' '}
        <code className="font-mono text-[#F4F4F5]">crypto.subtle</code>. Any tampering or wrong password fails GCM tag verification.
      </AlertBanner>

      {/* Mode Switch Tabs */}
      <div className="inline-flex rounded-xl bg-vyra-card border border-vyra-border p-1">
        <button
          type="button"
          onClick={() => setTab('encrypt')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'encrypt' ? 'bg-[#14b8a6] text-[#06090e] font-semibold' : 'text-vyra-muted hover:text-vyra-text'
          }`}
        >
          <Lock className="h-3.5 w-3.5" />
          Encrypt Text
        </button>
        <button
          type="button"
          onClick={() => setTab('decrypt')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'decrypt' ? 'bg-[#14b8a6] text-[#06090e] font-semibold' : 'text-vyra-muted hover:text-vyra-text'
          }`}
        >
          <Unlock className="h-3.5 w-3.5" />
          Decrypt Payload
        </button>
      </div>

      {tab === 'encrypt' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Encrypt Input */}
          <Card className="lg:col-span-6">
            <CardHeader
              title="Plaintext & Passphrase"
              description="Enter confidential text and a strong passphrase (never hardcoded or saved)"
            />
            <form onSubmit={handleEncrypt} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Plaintext Message
                </label>
                <textarea
                  rows={6}
                  value={plaintext}
                  onChange={(e) => {
                    setPlaintext(e.target.value);
                    setEncError(null);
                  }}
                  placeholder="Enter sensitive note, secret token, or message to encrypt locally..."
                  className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
                />
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-medium text-vyra-muted">
                  Encryption Password (min 6 characters)
                </label>
                <div className="relative flex items-center">
                  <KeyRound className="h-4 w-4 text-vyra-muted absolute left-3 pointer-events-none" />
                  <input
                    type={showEncPwd ? 'text' : 'password'}
                    value={encPassword}
                    autoComplete="new-password"
                    onChange={(e) => {
                      setEncPassword(e.target.value);
                      setEncError(null);
                    }}
                    placeholder="Enter a strong passphrase..."
                    className="w-full h-10 pl-9 pr-10 rounded-xl bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowEncPwd((p) => !p)}
                    aria-label={showEncPwd ? 'Hide password' : 'Show password'}
                    className="absolute right-3 text-vyra-muted hover:text-vyra-text"
                  >
                    {showEncPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                {encPassword && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-vyra-muted">Passphrase Strength</span>
                      <span className="font-semibold" style={{ color: pwdStrength.color }}>
                        {pwdStrength.label}
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-vyra-bg overflow-hidden border border-vyra-border">
                      <div
                        className="h-full transition-all"
                        style={{ width: `${pwdStrength.score}%`, backgroundColor: pwdStrength.color }}
                      />
                    </div>
                  </div>
                )}
              </div>

              {encError && <AlertBanner variant="critical">{encError}</AlertBanner>}

              <div className="flex flex-wrap gap-2.5 pt-1">
                <Button
                  type="submit"
                  loading={encLoading}
                  icon={<Lock className="h-4 w-4" />}
                >
                  Encrypt (AES-256-GCM)
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => {
                    setPlaintext('');
                    setEncPassword('');
                    setEncResult(null);
                    setEncError(null);
                  }}
                  icon={<Eraser className="h-4 w-4" />}
                >
                  Clear
                </Button>
              </div>
            </form>
          </Card>

          {/* Encrypted Output */}
          <Card className="lg:col-span-6 space-y-4">
            <CardHeader
              title="Authenticated Ciphertext Output (Base64)"
              description="Self-contained payload including random salt, IV, and GCM authentication tag"
              action={encResult && <PillBadge variant="success">Encrypted</PillBadge>}
            />

            {!encResult ? (
              <EmptyState
                icon={<Lock className="h-5 w-5" />}
                title="No Ciphertext Generated"
                description="Provide plaintext and a password on the left to run PBKDF2 + AES-256-GCM encryption locally."
              />
            ) : (
              <div className="space-y-4">
                <div className="rounded-xl bg-[#06090e] border border-[#14b8a6]/35 p-4 font-mono text-xs text-[#2dd4bf] break-all max-h-48 overflow-auto select-all">
                  {encResult.ciphertextBase64}
                </div>

                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={async () => {
                      const ok = await copyToClipboard(encResult.ciphertextBase64);
                      notify(ok ? 'success' : 'error', ok ? 'Ciphertext copied' : 'Copy failed');
                    }}
                    icon={<Copy className="h-3.5 w-3.5" />}
                  >
                    Copy Base64 Ciphertext
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={handleSendToDecrypt}
                    icon={<ArrowRightLeft className="h-3.5 w-3.5" />}
                  >
                    Test in Decrypt Tab
                  </Button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                  <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                    <span className="text-[10px] uppercase tracking-wider text-vyra-muted block">
                      Algorithm / KDF
                    </span>
                    <span className="font-mono text-vyra-text mt-1 block">
                      {encResult.algorithm} · {encResult.iterations.toLocaleString()} iters
                    </span>
                  </div>
                  <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                    <span className="text-[10px] uppercase tracking-wider text-vyra-muted block">
                      Payload Timing
                    </span>
                    <span className="font-mono text-vyra-text mt-1 block">
                      {encResult.ciphertextBytes} bytes · {encResult.durationMs} ms
                    </span>
                  </div>
                  <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                    <span className="text-[10px] uppercase tracking-wider text-vyra-muted block">
                      Random Salt (16B Hex)
                    </span>
                    <span className="font-mono text-[11px] text-vyra-muted break-all mt-1 block">
                      {encResult.saltHex}
                    </span>
                  </div>
                  <div className="rounded-lg bg-vyra-bg border border-vyra-border p-3">
                    <span className="text-[10px] uppercase tracking-wider text-vyra-muted block">
                      Random IV (12B Hex)
                    </span>
                    <span className="font-mono text-[11px] text-vyra-muted break-all mt-1 block">
                      {encResult.ivHex}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </Card>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Decrypt Form */}
          <Card className="lg:col-span-6">
            <CardHeader
              title="Encrypted Base64 Input"
              description="Paste CipherSift Base64 ciphertext and supply the original passphrase"
            />
            <form onSubmit={handleDecrypt} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Encrypted Base64 Payload
                </label>
                <textarea
                  rows={6}
                  value={ciphertextInput}
                  onChange={(e) => {
                    setCiphertextInput(e.target.value);
                    setDecError(null);
                  }}
                  placeholder="Paste Base64 AES-256-GCM payload here..."
                  className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Decryption Password
                </label>
                <div className="relative flex items-center">
                  <KeyRound className="h-4 w-4 text-vyra-muted absolute left-3 pointer-events-none" />
                  <input
                    type={showDecPwd ? 'text' : 'password'}
                    value={decPassword}
                    autoComplete="current-password"
                    onChange={(e) => {
                      setDecPassword(e.target.value);
                      setDecError(null);
                    }}
                    placeholder="Enter the password used during encryption..."
                    className="w-full h-10 pl-9 pr-10 rounded-xl bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowDecPwd((p) => !p)}
                    aria-label={showDecPwd ? 'Hide password' : 'Show password'}
                    className="absolute right-3 text-vyra-muted hover:text-vyra-text"
                  >
                    {showDecPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {decError && (
                <AlertBanner variant="critical" title="Authentication / Decryption Failure">
                  {decError}
                </AlertBanner>
              )}

              <div className="flex flex-wrap gap-2.5 pt-1">
                <Button
                  type="submit"
                  loading={decLoading}
                  icon={<Unlock className="h-4 w-4" />}
                >
                  Decrypt Payload
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => {
                    setCiphertextInput('');
                    setDecPassword('');
                    setDecResult(null);
                    setDecError(null);
                  }}
                  icon={<Eraser className="h-4 w-4" />}
                >
                  Clear
                </Button>
              </div>
            </form>
          </Card>

          {/* Decrypted Output */}
          <Card className="lg:col-span-6 space-y-4">
            <CardHeader
              title="Verified Plaintext Output"
              description="Displayed only after AES-256-GCM integrity tag verification succeeds"
              action={
                decResult && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={async () => {
                      const ok = await copyToClipboard(decResult.plaintext);
                      notify(ok ? 'success' : 'error', ok ? 'Plaintext copied' : 'Copy failed');
                    }}
                    icon={<Copy className="h-3.5 w-3.5" />}
                  >
                    Copy Text
                  </Button>
                )
              }
            />

            {!decResult ? (
              <EmptyState
                icon={<Unlock className="h-5 w-5" />}
                title="Awaiting Decryption"
                description="Paste Base64 ciphertext and provide the correct passphrase to verify authenticity and recover plaintext."
              />
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center gap-2">
                  <PillBadge variant="success">
                    <ShieldCheck className="h-3 w-3" />
                    GCM Auth Tag Verified
                  </PillBadge>
                  <PillBadge variant="neutral">{decResult.durationMs} ms</PillBadge>
                </div>
                <pre className="w-full min-h-[160px] max-h-72 overflow-auto rounded-xl bg-vyra-bg border border-[#22C55E]/35 p-4 text-xs font-mono text-vyra-text whitespace-pre-wrap break-words">
                  {decResult.plaintext}
                </pre>
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
