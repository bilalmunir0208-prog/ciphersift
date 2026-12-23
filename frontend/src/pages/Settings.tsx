import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Database,
  Info,
  Palette,
  Plus,
  RotateCcw,
  ShieldCheck,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { ModeBadge, PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { PageHeader } from '../components/common/PageHeader';
import { APP_VERSION, DEFAULT_URL_SHORTENERS, TOOLS_META } from '../data/demoData';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import { ThemePreset } from '../types';
import { detectBrowserCapabilities } from '../utils/capabilities';

const THEMES: Array<{ id: ThemePreset; name: string; description: string; swatches: string[] }> = [
  {
    id: 'cyber-dark',
    name: 'Parrot Obsidian (Default)',
    description: 'Matte obsidian black (#06090e), dark charcoal cards (#0d141c), and Mint-Teal (#14b8a6) accents.',
    swatches: ['#06090e', '#0d141c', '#1b2634', '#14b8a6'],
  },
  {
    id: 'obsidian-contrast',
    name: 'Deep Obsidian Contrast',
    description: 'Ultra-deep matte black backdrop with crisper borders for bright presentation rooms.',
    swatches: ['#030508', '#0b1118', '#223042', '#2dd4bf'],
  },
  {
    id: 'crimson-slate',
    name: 'Midnight Slate',
    description: 'Cool dark steel-slate surfaces paired with Mint-Teal highlights and crisp white text.',
    swatches: ['#070c12', '#101924', '#1f3042', '#2dd4bf'],
  },
];

export function Settings() {
  const {
    settings,
    history,
    updateSettings,
    clearHistory,
    restoreDemoHistory,
  } = useAppContext();
  const { notify } = useToast();
  const capabilities = useMemo(() => detectBrowserCapabilities(), []);

  const [newShortener, setNewShortener] = useState('');

  const handleAddShortener = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newShortener
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/\/.*$/, '');
    if (!cleaned || !cleaned.includes('.')) {
      notify('error', 'Invalid domain', 'Enter a valid domain such as "short.ly".');
      return;
    }
    if (settings.customShorteners.includes(cleaned)) {
      notify('warning', 'Already listed', `"${cleaned}" is already in the shortener list.`);
      return;
    }
    updateSettings({ customShorteners: [...settings.customShorteners, cleaned] });
    setNewShortener('');
    notify('success', 'Shortener added', `"${cleaned}" will now be flagged by the URL Analyzer.`);
  };

  const handleRemoveShortener = (domain: string) => {
    updateSettings({
      customShorteners: settings.customShorteners.filter((d) => d !== domain),
    });
  };

  const handleResetShorteners = () => {
    updateSettings({ customShorteners: DEFAULT_URL_SHORTENERS });
    notify('info', 'Shortener list reset', 'Restored default demonstration URL shortener list.');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings & System Diagnostics"
        description="Configure local visual preferences, manage browser-stored history, inspect API capabilities, and review CipherSift architecture."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Theme Preferences */}
        <Card className="lg:col-span-7">
          <CardHeader
            title="Theme Preferences"
            description="Dark-first cybersecurity themes stored locally in your browser"
            action={<Palette className="h-4 w-4 text-[#2dd4bf]" />}
          />
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {THEMES.map((theme) => {
              const active = settings.theme === theme.id;
              return (
                <button
                  key={theme.id}
                  type="button"
                  onClick={() => {
                    updateSettings({ theme: theme.id });
                    notify('success', 'Theme updated', `Switched to ${theme.name}.`);
                  }}
                  className={`text-left rounded-xl p-3.5 border transition-all ${
                    active
                      ? 'border-[#14b8a6] bg-[#14b8a6]/10'
                      : 'border-vyra-border bg-vyra-bg/60 hover:border-[#3A3A47]'
                  }`}
                >
                  <div className="flex items-center gap-1.5 mb-2.5">
                    {theme.swatches.map((hex, i) => (
                      <span
                        key={i}
                        className="h-4 w-4 rounded-md border border-white/15"
                        style={{ backgroundColor: hex }}
                      />
                    ))}
                  </div>
                  <p className="text-xs font-semibold text-vyra-text">{theme.name}</p>
                  <p className="text-[11px] text-vyra-muted mt-1 leading-snug">
                    {theme.description}
                  </p>
                </button>
              );
            })}
          </div>
        </Card>

        {/* Local Storage & Privacy Controls */}
        <Card className="lg:col-span-5">
          <CardHeader
            title="Local Data & History Controls"
            description="All records reside strictly in browser localStorage"
            action={<Database className="h-4 w-4 text-[#2dd4bf]" />}
          />

          <div className="space-y-3">
            <label className="flex items-center justify-between gap-3 rounded-lg bg-vyra-bg/60 border border-vyra-border px-3.5 py-2.5 cursor-pointer">
              <div>
                <p className="text-xs font-medium text-vyra-text">Auto-log Sanitized Scans</p>
                <p className="text-[11px] text-vyra-muted">
                  Save non-sensitive scan summaries to Scan History
                </p>
              </div>
              <input
                type="checkbox"
                checked={settings.saveHistoryAutomatically}
                onChange={(e) =>
                  updateSettings({ saveHistoryAutomatically: e.target.checked })
                }
                className="h-4 w-4 accent-[#14b8a6]"
              />
            </label>

            <label className="flex items-center justify-between gap-3 rounded-lg bg-vyra-bg/60 border border-vyra-border px-3.5 py-2.5 cursor-pointer">
              <div>
                <p className="text-xs font-medium text-vyra-text">Show Workspace Preview Seed Data</p>
                <p className="text-[11px] text-vyra-muted">
                  Display sample records alongside live local scans
                </p>
              </div>
              <input
                type="checkbox"
                checked={settings.showDemoSeedData}
                onChange={(e) => updateSettings({ showDemoSeedData: e.target.checked })}
                className="h-4 w-4 accent-[#14b8a6]"
              />
            </label>

            <label className="flex items-center justify-between gap-3 rounded-lg bg-vyra-bg/60 border border-vyra-border px-3.5 py-2.5 cursor-pointer">
              <div>
                <p className="text-xs font-medium text-vyra-text">Compact History Rows</p>
                <p className="text-[11px] text-vyra-muted">Increase table density in Scan History</p>
              </div>
              <input
                type="checkbox"
                checked={settings.compactTables}
                onChange={(e) => updateSettings({ compactTables: e.target.checked })}
                className="h-4 w-4 accent-[#14b8a6]"
              />
            </label>

            <div className="pt-2 flex flex-wrap gap-2">
              <Button
                variant="danger"
                size="sm"
                onClick={() => {
                  void clearHistory().then((res) => {
                    notify(
                      'success',
                      'History cleared',
                      res.backendCleared
                        ? `Removed ${res.backendDeletedCount} SQLite record(s) and local entries.`
                        : 'Removed all local scan entries.'
                    );
                  });
                }}
                icon={<Trash2 className="h-3.5 w-3.5" />}
              >
                Clear Local History ({history.length})
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  restoreDemoHistory();
                  notify('info', 'Demo entries restored');
                }}
                icon={<RotateCcw className="h-3.5 w-3.5" />}
              >
                Restore Demo Data
              </Button>
            </div>
          </div>
        </Card>
      </div>

      {/* Configurable URL Shortener Demo List */}
      <Card>
        <CardHeader
          title="Configurable URL Shortener List (Module 2)"
          description="Customize the local domain list checked by the URL Security Analyzer"
          action={
            <Button
              variant="ghost"
              size="sm"
              onClick={handleResetShorteners}
              icon={<RotateCcw className="h-3.5 w-3.5" />}
            >
              Reset Defaults
            </Button>
          }
        />
        <form onSubmit={handleAddShortener} className="flex flex-col sm:flex-row gap-2 mb-4">
          <input
            type="text"
            value={newShortener}
            onChange={(e) => setNewShortener(e.target.value)}
            placeholder="Add shortener domain (e.g., short.link)"
            className="flex-1 h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
          />
          <Button type="submit" size="sm" icon={<Plus className="h-3.5 w-3.5" />}>
            Add Domain
          </Button>
        </form>
        <div className="flex flex-wrap gap-2">
          {settings.customShorteners.map((domain) => (
            <span
              key={domain}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text"
            >
              {domain}
              <button
                type="button"
                onClick={() => handleRemoveShortener(domain)}
                aria-label={`Remove ${domain}`}
                className="text-vyra-muted hover:text-[#EF4444]"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
      </Card>

      {/* Browser Capabilities & Privacy Architecture */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Card className="lg:col-span-6">
          <CardHeader
            title="Browser Capability Diagnostics"
            description="Runtime verification of client-side APIs used by CipherSift"
            action={<Cpu className="h-4 w-4 text-[#2dd4bf]" />}
          />
          <div className="space-y-2.5">
            {capabilities.map((cap) => (
              <div
                key={cap.id}
                className="rounded-lg bg-vyra-bg/70 border border-vyra-border p-3 flex items-start justify-between gap-3"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <p className="text-xs font-semibold text-vyra-text">{cap.name}</p>
                    <span className="text-[10px] font-mono text-vyra-muted">{cap.usedBy}</span>
                  </div>
                  <p className="text-[11px] text-vyra-muted mt-1">{cap.detail}</p>
                </div>
                {cap.supported ? (
                  <CheckCircle2 className="h-4 w-4 text-[#22C55E] shrink-0 mt-0.5" />
                ) : (
                  <XCircle className="h-4 w-4 text-[#EF4444] shrink-0 mt-0.5" />
                )}
              </div>
            ))}
          </div>
        </Card>

        <Card className="lg:col-span-6 space-y-4">
          <CardHeader
            title="Data Privacy & About CipherSift"
            description="Threat Intel Workspace architecture & privacy posture"
            action={<PillBadge variant="accent">v{APP_VERSION}</PillBadge>}
          />

          <AlertBanner variant="success" title="Hybrid Local-First Security Architecture">
            CipherSift pairs a local FastAPI + SQLite threat analytics backend with 100% client-side
            Web Crypto API, Canvas LSB steganography, and WebRTC diagnostics. Cryptographic keys,
            passphrases, and raw secret payloads never leave your browser memory.
          </AlertBanner>

          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">Platform Name</span>
              <span className="font-semibold text-vyra-text">CipherSift</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">Tagline</span>
              <span className="text-vyra-text">See the Threat. Decode the Risk.</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">Release Version</span>
              <span className="font-mono text-[#2dd4bf]">{APP_VERSION}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">Execution Model</span>
              <span className="text-[#22C55E] font-medium inline-flex items-center gap-1">
                <ShieldCheck className="h-3.5 w-3.5" />
                Threat Intel Workspace
              </span>
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-xs font-semibold text-vyra-text flex items-center gap-1.5">
              <Info className="h-3.5 w-3.5 text-[#2dd4bf]" />
              Module Capability Transparency Matrix
            </p>
            <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
              {TOOLS_META.map((t) => (
                <div
                  key={t.id}
                  className="rounded-lg bg-vyra-bg/60 border border-vyra-border px-3 py-2 flex items-start justify-between gap-2"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-vyra-text">{t.name}</p>
                    <p className="text-[11px] text-vyra-muted leading-snug">{t.honestScope}</p>
                  </div>
                  <div className="shrink-0">
                    <ModeBadge mode={t.modeTag} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
