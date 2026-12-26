import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Eraser,
  Link2,
  Play,
  Server,
  ShieldAlert,
  Sparkles,
  WifiOff,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { PillBadge, RiskBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { EmptyState } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { RiskGauge } from '../components/common/RiskGauge';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import {
  analyzePhishingViaApi,
  ApiValidationError,
  BackendPhishingResponse,
} from '../services/api';
import { analyzePhishingInput, PhishingAnalysisResult } from '../services/phishingAnalyzer';
import { copyToClipboard, riskToStatus, truncateText } from '../utils/formatters';

const SAMPLE_PRESETS = [
  {
    label: 'High-Risk Phish Demo',
    text: `URGENT: Dear Customer, your PayPal account has been suspended due to unauthorized access. You must verify your password and update billing details within 24 hours to avoid permanent termination.\n\nClick here to sign in immediately: http://secure-login.paypal-verify.account-update.xyz/auth?session=99182`,
  },
  {
    label: 'Direct IP / @ Obfuscation',
    text: `Final notice from Microsoft IT Support: reset password now at https://login.microsoft.com@198.51.100.42/sso-reset or your mailbox will be locked today.`,
  },
  {
    label: 'Benign Notification',
    text: `Hi team, the quarterly architecture notes have been published on https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto for tomorrow's review meeting.`,
  },
];

function mapBackendPhishingToResult(
  res: BackendPhishingResponse,
  rawInput: string
): PhishingAnalysisResult {
  const urls = res.extracted_urls.map((u) => u.url);
  const trimmed = rawInput.trim();
  const isSingleUrl =
    urls.length === 1 &&
    !/\s/.test(trimmed) &&
    (trimmed === urls[0] ||
      /^(?:https?:|www\.)/i.test(trimmed) ||
      trimmed.replace(/^[a-z]+:[/\\]*/i, '').toLowerCase() ===
        urls[0].replace(/^https?:\/\//i, '').toLowerCase());
  const inputType: PhishingAnalysisResult['inputType'] = isSingleUrl
    ? 'URL'
    : urls.length > 0
      ? 'Hybrid (Message + Links)'
      : 'Message / Text';

  const urgencyIndicators: string[] = [];
  const suspiciousKeywords: string[] = [];
  const domainMismatchIndicators: string[] = [];

  for (const ind of res.indicators) {
    if (ind.id === 'PHISH_URGENCY' || ind.id === 'PHISH_PRESSURE_STYLE') {
      urgencyIndicators.push(ind.name);
    } else if (
      ind.id === 'PHISH_CREDENTIALS' ||
      ind.id === 'PHISH_FINANCIAL_LURE' ||
      ind.id === 'PHISH_KEYWORDS'
    ) {
      suspiciousKeywords.push(ind.name);
    } else if (
      ind.id === 'PHISH_BRAND_MISMATCH' ||
      ind.id === 'PHISH_BRAND_IMPERSONATION' ||
      ind.id === 'PHISH_HOMOGLYPH_BRAND' ||
      ind.id === 'PHISH_MALFORMED_URL' ||
      ind.id === 'PHISH_SUSPICIOUS_TLD' ||
      ind.id === 'PHISH_URL_TYPOSQUAT' ||
      ind.id === 'PHISH_URL_MIXED_SCRIPT' ||
      ind.id === 'PHISH_URL_IDN_SPOOF' ||
      ind.id === 'PHISH_URL_REDIRECT' ||
      ind.id === 'PHISH_RISKY_URL'
    ) {
      domainMismatchIndicators.push(ind.detail);
    }
  }

  const triggeredRules = res.indicators
    .filter((ind) => ind.status !== 'PASS')
    .map((ind) => ({
      id: ind.id,
      category: ind.id.includes('BRAND') || ind.id.includes('URL')
        ? 'Domain & Brand'
        : ind.id.includes('URGENCY') || ind.id.includes('PRESSURE')
          ? 'Social Engineering'
          : 'Credential / Lure',
      title: ind.name,
      description: ind.detail,
      severity: ind.severity,
      weight: ind.weight,
    }));

  return {
    riskScore: res.risk_score,
    classification: res.verdict,
    inputType,
    extractedUrls: urls,
    suspiciousKeywords,
    urgencyIndicators,
    domainMismatchIndicators,
    triggeredRules,
    summary: res.summary,
    analyzedAt: res.created_at,
  };
}

export function PhishingDetector() {
  const {
    addScanRecord,
    addNotification,
    refreshBackendHistory,
    refreshBackendHealth,
  } = useAppContext();
  const { notify } = useToast();

  const [input, setInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<PhishingAnalysisResult | null>(null);
  const [recommendations, setRecommendations] = useState<string[]>([]);
  const [engineSource, setEngineSource] = useState<'backend' | 'local' | null>(null);

  const handleAnalyze = async () => {
    const trimmed = input.trim();
    if (!trimmed) {
      setError('Enter a suspicious URL, SMS, or message body to analyze.');
      notify('error', 'Input required', 'Paste a URL or message before running analysis.');
      return;
    }
    if (trimmed.length < 5) {
      setError('Input is too short for meaningful heuristic evaluation (minimum 5 characters).');
      return;
    }

    setError(null);
    setLoading(true);

    const urlMatch = trimmed.match(/https?:\/\/[^\s<>'"]+/i);
    const optionalUrl = urlMatch ? urlMatch[0] : undefined;

    try {
      const apiRes = await analyzePhishingViaApi(trimmed, optionalUrl);
      const mapped = mapBackendPhishingToResult(apiRes, trimmed);
      setResult(mapped);
      setRecommendations(apiRes.recommendations ?? []);
      setEngineSource('backend');

      void refreshBackendHistory();
      void refreshBackendHealth();

      if (mapped.classification === 'High' || mapped.classification === 'Critical') {
        addNotification({
          title: `${mapped.classification} Risk in Phishing Detector`,
          message: `Message scored ${mapped.riskScore}/100 (${mapped.triggeredRules.length} indicator(s)).`,
          severity: mapped.classification === 'Critical' ? 'critical' : 'warning',
          route: '/history',
        });
      }

      notify(
        mapped.riskScore >= 60 ? 'warning' : 'success',
        'Phishing scan complete (FastAPI Backend)',
        `Score ${mapped.riskScore}/100 — ${mapped.classification} · Saved to SQLite`
      );
    } catch (err) {
      if (err instanceof ApiValidationError) {
        setError(err.message);
        notify('error', 'Validation error', err.message);
      } else {
        // Offline / unreachable backend -> seamless local fallback
        const analysis = analyzePhishingInput(trimmed);
        setResult(analysis);
        setRecommendations([]);
        setEngineSource('local');

        addScanRecord({
          moduleId: 'phishing',
          moduleName: 'Phishing Detector',
          target: `${analysis.inputType}: "${truncateText(trimmed.replace(/\s+/g, ' '), 46)}"`,
          riskScore: analysis.riskScore,
          classification: analysis.classification,
          status: riskToStatus(analysis.classification),
          summary: analysis.summary,
          findings:
            analysis.triggeredRules.length > 0
              ? analysis.triggeredRules.map((r) => `[${r.id}] ${r.title} (+${r.weight})`)
              : ['No heuristic phishing rules triggered.'],
          modeTag: 'Heuristic Engine',
        });

        notify(
          analysis.riskScore >= 60 ? 'warning' : 'info',
          'Phishing scan complete (Local Fallback)',
          `Backend offline · Score ${analysis.riskScore}/100 — ${analysis.classification}`
        );
        void refreshBackendHealth();
      }
    } finally {
      setLoading(false);
    }
  };

  const handleClear = () => {
    setInput('');
    setResult(null);
    setRecommendations([]);
    setEngineSource(null);
    setError(null);
  };

  const handleCopyReport = async () => {
    if (!result) return;
    const report = [
      `CipherSift Phishing Heuristic Report (${engineSource === 'backend' ? 'FastAPI Backend' : 'Local Fallback'})`,
      `Classification: ${result.classification} (${result.riskScore}/100)`,
      `Input Type: ${result.inputType}`,
      `Summary: ${result.summary}`,
      'Triggered Rules:',
      ...(result.triggeredRules.length > 0
        ? result.triggeredRules.map((r) => `- [${r.id}] ${r.title} (+${r.weight}): ${r.evidence ?? r.description}`)
        : ['- None']),
      ...(recommendations.length > 0
        ? ['Recommendations:', ...recommendations.map((r) => `- ${r}`)]
        : []),
    ].join('\n');

    const ok = await copyToClipboard(report);
    notify(ok ? 'success' : 'error', ok ? 'Report copied' : 'Copy failed');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Phishing Detector"
        description="Analyze messages and links via the CipherSift FastAPI backend (with automatic local heuristic fallback) for urgency tactics, credential harvesting, and brand impersonation."
        modeTag={engineSource === 'backend' ? 'FastAPI Backend' : 'Heuristic Engine'}
        honestScope="Submits text to local FastAPI (/api/analyze/phishing) and logs to SQLite when online, or falls back to local JS rules if offline."
      />

      <AlertBanner variant="info" title="Transparent Heuristic Detection + Offline Resilience">
        Every point in the risk score is derived from transparent rule-based heuristics (urgency
        tactics, credential lures, and brand impersonation). When the local FastAPI backend is
        online, results are saved to SQLite; if offline, CipherSift automatically runs locally in
        your browser.
      </AlertBanner>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Input Panel */}
        <Card className="lg:col-span-7 space-y-4">
          <CardHeader
            title="Suspicious Message or URL Input"
            description="Paste an SMS, chat message, email snippet, or suspicious URL"
            action={
              <div className="flex flex-wrap gap-1.5">
                {SAMPLE_PRESETS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => {
                      setInput(preset.text);
                      setError(null);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-vyra-bg border border-vyra-border text-[11px] text-vyra-muted hover:text-[#2dd4bf] hover:border-[#14b8a6]/40 transition-colors"
                  >
                    <Sparkles className="h-3 w-3" />
                    {preset.label}
                  </button>
                ))}
              </div>
            }
          />

          <div className="space-y-2">
            <textarea
              rows={7}
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                if (error) setError(null);
              }}
              placeholder="Paste suspicious URL or phishing message text here..."
              className="w-full rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-sm text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 font-mono leading-relaxed resize-y"
            />
            <div className="flex items-center justify-between text-[11px] text-vyra-muted">
              <span>{input.length} characters</span>
              <span>FastAPI backend with automatic offline fallback</span>
            </div>
          </div>

          {error && <AlertBanner variant="critical">{error}</AlertBanner>}

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <Button
              variant="primary"
              loading={loading}
              onClick={handleAnalyze}
              icon={<Play className="h-4 w-4" />}
            >
              Analyze for Phishing
            </Button>
            <Button
              variant="secondary"
              onClick={handleClear}
              disabled={!input && !result}
              icon={<Eraser className="h-4 w-4" />}
            >
              Clear
            </Button>
            {result && (
              <Button
                variant="ghost"
                onClick={handleCopyReport}
                icon={<Copy className="h-4 w-4" />}
              >
                Copy Report
              </Button>
            )}
          </div>
        </Card>

        {/* Score Overview Panel */}
        <Card className="lg:col-span-5 flex flex-col justify-between">
          <CardHeader
            title="Threat Assessment Score"
            description="Weighted sum of triggered heuristic indicators (0–100)"
            action={
              engineSource &&
              (engineSource === 'backend' ? (
                <PillBadge variant="success">
                  <Server className="h-3 w-3" /> FastAPI
                </PillBadge>
              ) : (
                <PillBadge variant="warning">
                  <WifiOff className="h-3 w-3" /> Local
                </PillBadge>
              ))
            }
          />
          {!result ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" />}
              title="Ready to Inspect"
              description="Enter a message or URL on the left (or pick a sample preset) and click Analyze."
            />
          ) : (
            <div className="space-y-5">
              <div className="flex flex-col items-center py-2">
                <RiskGauge score={result.riskScore} classification={result.classification} />
              </div>

              <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-vyra-muted">Detected Input Type</span>
                  <span className="font-medium text-vyra-text">{result.inputType}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-vyra-muted">Triggered Rules</span>
                  <span className="font-mono font-semibold text-vyra-text">
                    {result.triggeredRules.length}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-vyra-muted">Extracted Links</span>
                  <span className="font-mono font-semibold text-vyra-text">
                    {result.extractedUrls.length}
                  </span>
                </div>
              </div>

              <p className="text-xs text-vyra-muted leading-relaxed">{result.summary}</p>
            </div>
          )}
        </Card>
      </div>

      {/* Detailed Analysis Report */}
      {result && (
        <div className="space-y-5">
          {/* Indicator Breakdown Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card>
              <CardHeader title="Urgency Indicators" description="Coercive deadline & fear cues" />
              {result.urgencyIndicators.length === 0 ? (
                <p className="text-xs text-[#22C55E] flex items-center gap-1.5">
                  <CheckCircle2 className="h-4 w-4" /> None detected
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {result.urgencyIndicators.map((kw, i) => (
                    <PillBadge key={i} variant="warning">
                      {kw}
                    </PillBadge>
                  ))}
                </div>
              )}
            </Card>

            <Card>
              <CardHeader title="Suspicious Keywords" description="Credential & social engineering lures" />
              {result.suspiciousKeywords.length === 0 ? (
                <p className="text-xs text-[#22C55E] flex items-center gap-1.5">
                  <CheckCircle2 className="h-4 w-4" /> None detected
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {result.suspiciousKeywords.map((kw, i) => (
                    <PillBadge key={i} variant="accent">
                      {kw}
                    </PillBadge>
                  ))}
                </div>
              )}
            </Card>

            <Card>
              <CardHeader title="Domain Mismatches" description="Brand impersonation & URL tricks" />
              {result.domainMismatchIndicators.length === 0 ? (
                <p className="text-xs text-[#22C55E] flex items-center gap-1.5">
                  <CheckCircle2 className="h-4 w-4" /> None detected
                </p>
              ) : (
                <ul className="space-y-1.5 text-xs text-[#FECACA]">
                  {result.domainMismatchIndicators.map((item, i) => (
                    <li key={i} className="flex items-start gap-1.5">
                      <AlertTriangle className="h-3.5 w-3.5 text-[#EF4444] shrink-0 mt-0.5" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>

          {/* Recommendations */}
          {recommendations.length > 0 && (
            <Card>
              <CardHeader
                title="Recommended Actions"
                description="Guidance tailored to detected phishing indicators"
              />
              <ul className="space-y-2 text-xs text-vyra-text">
                {recommendations.map((rec, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2 rounded-lg bg-vyra-bg border border-vyra-border px-3 py-2.5"
                  >
                    <CheckCircle2 className="h-4 w-4 text-[#2dd4bf] shrink-0 mt-0.5" />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </Card>
          )}

          {/* Extracted Links */}
          {result.extractedUrls.length > 0 && (
            <Card>
              <CardHeader
                title="Extracted Links"
                description="URLs parsed from the submitted payload (rendered safely as plain text)"
              />
              <div className="space-y-2">
                {result.extractedUrls.map((url, idx) => (
                  <div
                    key={idx}
                    className="rounded-lg bg-vyra-bg border border-vyra-border px-3.5 py-2.5 flex items-center gap-2.5 text-xs font-mono text-vyra-text break-all"
                  >
                    <Link2 className="h-4 w-4 text-[#2dd4bf] shrink-0" />
                    <span>{url}</span>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Triggered Rules Table */}
          <Card>
            <CardHeader
              title="Triggered Heuristic Rules"
              description="Exact rules contributing to the calculated risk score"
              action={<RiskBadge level={result.classification} />}
            />

            {result.triggeredRules.length === 0 ? (
              <AlertBanner variant="success" title="No Rules Triggered">
                None of the heuristic rules matched this input. Absence of heuristic triggers
                does not guarantee safety—verify unexpected requests via trusted channels.
              </AlertBanner>
            ) : (
              <div className="space-y-2.5">
                {result.triggeredRules.map((rule) => (
                  <div
                    key={rule.id}
                    className="rounded-xl bg-vyra-bg/70 border border-vyra-border p-4 flex flex-col sm:flex-row sm:items-start justify-between gap-3"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#1b2634] text-[#2dd4bf]">
                          {rule.id}
                        </span>
                        <span className="text-xs font-semibold text-vyra-text">{rule.title}</span>
                        <PillBadge variant="neutral">{rule.category}</PillBadge>
                      </div>
                      <p className="text-xs text-vyra-muted">{rule.description}</p>
                      {rule.evidence && (
                        <p className="text-[11px] font-mono text-[#F4F4F5]/85 bg-[#0d141c] border border-vyra-border rounded px-2.5 py-1 inline-block mt-1 break-all">
                          {rule.evidence}
                        </p>
                      )}
                    </div>
                    <div className="shrink-0 text-right">
                      <span className="inline-flex items-center px-2.5 py-1 rounded-lg bg-[#14b8a6]/15 border border-[#14b8a6]/30 font-mono text-xs font-semibold text-[#2dd4bf]">
                        +{rule.weight} pts
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
