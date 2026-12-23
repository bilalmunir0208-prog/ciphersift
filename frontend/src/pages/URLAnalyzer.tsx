import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2,
  Copy,
  Eraser,
  Globe,
  Play,
  Server,
  Settings2,
  Sparkles,
  WifiOff,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { CheckStatusBadge, PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { EmptyState } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { RiskGauge } from '../components/common/RiskGauge';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import {
  analyzeUrlViaApi,
  ApiValidationError,
  BackendUrlResponse,
} from '../services/api';
import { analyzeUrlSecurity, UrlAnalysisResult } from '../services/urlAnalyzer';
import { copyToClipboard, riskToStatus, truncateText } from '../utils/formatters';

const URL_PRESETS = [
  {
    label: 'Suspicious Subdomain + HTTP',
    url: 'http://login-verify.secure-paypal.account-update.xyz/session/confirm?id=88412&redirect=%252Fauth',
  },
  {
    label: 'IP Hostname + @ Trick',
    url: 'http://accounts.google.com@203.0.113.55:8080/signin',
  },
  {
    label: 'URL Shortener',
    url: 'https://bit.ly/3xDemoLink',
  },
  {
    label: 'Clean HTTPS URL',
    url: 'https://developer.mozilla.org/en-US/docs/Web/API/URL',
  },
];

function mapBackendUrlToResult(res: BackendUrlResponse): UrlAnalysisResult {
  const queryParams = res.parsed.query
    ? new URLSearchParams(res.parsed.query)
    : null;
  let queryParamCount = 0;
  if (queryParams) {
    queryParams.forEach(() => {
      queryParamCount += 1;
    });
  }

  let hash = '(none)';
  try {
    const u = new URL(res.normalized_url);
    hash = u.hash || '(none)';
  } catch {
    // Keep default
  }

  return {
    valid: true,
    parsed: {
      normalizedUrl: res.normalized_url,
      protocol: `${res.parsed.protocol}:`,
      hostname: res.parsed.hostname,
      port: res.parsed.port ? String(res.parsed.port) : 'default',
      pathname: res.parsed.pathname || '/',
      search: res.parsed.query ? `?${res.parsed.query}` : '(none)',
      hash,
      subdomainCount: res.parsed.subdomain_depth,
      queryParamCount,
      length: res.normalized_url.length,
    },
    checks: res.indicators.map((ind) => ({
      id: ind.id,
      name: ind.name,
      status: ind.status,
      detail: ind.detail,
      impact: ind.weight,
    })),
    riskScore: res.risk_score,
    classification: res.verdict,
    summary: `FastAPI security audit evaluated ${res.indicators.length} structural indicators (score ${res.risk_score}/100 — ${res.verdict}).`,
    analyzedAt: res.created_at,
  };
}

export function URLAnalyzer() {
  const {
    settings,
    addScanRecord,
    addNotification,
    refreshBackendHistory,
    refreshBackendHealth,
  } = useAppContext();
  const { notify } = useToast();

  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);
  const [recommendations, setRecommendations] = useState<string[]>([]);
  const [engineSource, setEngineSource] = useState<'backend' | 'local' | null>(null);

  const handleAnalyze = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setResult({
        valid: false,
        error: 'Enter a URL to inspect.',
        checks: [],
        riskScore: 0,
        classification: 'Safe',
        summary: '',
        analyzedAt: new Date().toISOString(),
      });
      notify('error', 'Invalid URL', 'Enter a URL to inspect.');
      return;
    }

    setLoading(true);
    try {
      const apiRes = await analyzeUrlViaApi(trimmed, settings.customShorteners);
      const mapped = mapBackendUrlToResult(apiRes);
      setResult(mapped);
      setRecommendations(apiRes.recommendations ?? []);
      setEngineSource('backend');

      void refreshBackendHistory();
      void refreshBackendHealth();

      if (mapped.classification === 'High' || mapped.classification === 'Critical') {
        addNotification({
          title: `${mapped.classification} Risk in URL Security Analyzer`,
          message: `${truncateText(mapped.parsed?.normalizedUrl ?? trimmed, 54)} scored ${mapped.riskScore}/100.`,
          severity: mapped.classification === 'Critical' ? 'critical' : 'warning',
          route: '/history',
        });
      }

      notify(
        mapped.riskScore >= 60 ? 'warning' : 'success',
        'URL audit complete (FastAPI Backend)',
        `Score ${mapped.riskScore}/100 — ${mapped.classification} · Saved to SQLite`
      );
    } catch (err) {
      if (err instanceof ApiValidationError) {
        setResult({
          valid: false,
          error: err.message,
          checks: [],
          riskScore: 0,
          classification: 'Safe',
          summary: '',
          analyzedAt: new Date().toISOString(),
        });
        setRecommendations([]);
        setEngineSource('backend');
        notify('error', 'Invalid URL', err.message);
      } else {
        // Offline / unreachable backend -> seamless local browser fallback
        const analysis = analyzeUrlSecurity(trimmed, settings.customShorteners);
        setResult(analysis);
        setRecommendations([]);
        setEngineSource('local');

        if (!analysis.valid) {
          notify('error', 'Invalid URL', analysis.error);
        } else {
          addScanRecord({
            moduleId: 'url',
            moduleName: 'URL Security Analyzer',
            target: truncateText(analysis.parsed?.normalizedUrl ?? trimmed, 64),
            riskScore: analysis.riskScore,
            classification: analysis.classification,
            status: riskToStatus(analysis.classification),
            summary: analysis.summary,
            findings: analysis.checks.map((c) => `${c.status}: ${c.name} — ${c.detail}`),
            modeTag: 'Browser API',
          });

          notify(
            analysis.riskScore >= 60 ? 'warning' : 'info',
            'URL audit complete (Local Fallback)',
            `Backend offline · Score ${analysis.riskScore}/100 — ${analysis.classification}`
          );
        }
        void refreshBackendHealth();
      }
    } finally {
      setLoading(false);
    }
  };

  const handleCopyReport = async () => {
    if (!result || !result.valid || !result.parsed) return;
    const text = [
      `CipherSift URL Security Report (${engineSource === 'backend' ? 'FastAPI Backend' : 'Local Fallback'})`,
      `URL: ${result.parsed.normalizedUrl}`,
      `Risk Score: ${result.riskScore}/100 (${result.classification})`,
      'Checks:',
      ...result.checks.map((c) => `- [${c.status}] ${c.name}: ${c.detail}`),
      ...(recommendations.length > 0
        ? ['Recommendations:', ...recommendations.map((r) => `- ${r}`)]
        : []),
    ].join('\n');
    const ok = await copyToClipboard(text);
    notify(ok ? 'success' : 'error', ok ? 'Report copied' : 'Copy failed');
  };

  const passCount = result?.checks.filter((c) => c.status === 'PASS').length ?? 0;
  const warnCount = result?.checks.filter((c) => c.status === 'WARNING').length ?? 0;
  const failCount = result?.checks.filter((c) => c.status === 'FAIL').length ?? 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="URL Security Analyzer"
        description="Analyze URLs via the CipherSift FastAPI backend (with automatic browser URL API fallback) to evaluate HTTPS, IP-host obfuscation, suspicious TLDs, phishing keywords, and subdomain depth."
        modeTag={engineSource === 'backend' ? 'FastAPI Backend' : 'Browser API'}
        honestScope="Performs structural URL inspection via FastAPI + SQLite when online, or falls back to local browser heuristics if offline."
        actions={
          <Link to="/settings">
            <Button variant="secondary" size="sm" icon={<Settings2 className="h-3.5 w-3.5" />}>
              Edit Shortener List ({settings.customShorteners.length})
            </Button>
          </Link>
        }
      />

      <Card className="space-y-4">
        <CardHeader
          title="Target URL Input"
          description="CipherSift parses the URL structurally without ever opening or fetching the target site"
          action={
            <div className="flex flex-wrap gap-1.5">
              {URL_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setUrlInput(p.url)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-vyra-bg border border-vyra-border text-[11px] text-vyra-muted hover:text-[#2dd4bf] hover:border-[#14b8a6]/40 transition-colors"
                >
                  <Sparkles className="h-3 w-3" />
                  {p.label}
                </button>
              ))}
            </div>
          }
        />

        <form onSubmit={handleAnalyze} className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://example.com/login?next=dashboard"
            aria-label="Target URL"
            className="flex-1 h-11 px-4 rounded-xl bg-vyra-bg border border-vyra-border text-sm font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
          />
          <div className="flex gap-2">
            <Button type="submit" loading={loading} icon={<Play className="h-4 w-4" />}>
              Analyze URL
            </Button>
            <Button
              variant="secondary"
              onClick={() => {
                setUrlInput('');
                setResult(null);
                setRecommendations([]);
                setEngineSource(null);
              }}
              disabled={!urlInput && !result}
              icon={<Eraser className="h-4 w-4" />}
            >
              Clear
            </Button>
          </div>
        </form>

        {result && !result.valid && (
          <AlertBanner variant="critical" title="URL Parsing Error">
            {result.error}
          </AlertBanner>
        )}
      </Card>

      {!result || !result.valid || !result.parsed ? (
        <Card>
          <EmptyState
            icon={<Globe className="h-5 w-5" />}
            title="Awaiting URL Submission"
            description="Paste any URL above to inspect its parsed components and evaluate structural PASS/WARNING/FAIL security checks."
          />
        </Card>
      ) : (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Risk Summary */}
            <Card className="lg:col-span-4 flex flex-col justify-between">
              <CardHeader
                title="URL Risk Summary"
                description="Combined impact of failed & warning checks"
                action={
                  <div className="flex items-center gap-1.5">
                    {engineSource === 'backend' ? (
                      <PillBadge variant="success">
                        <Server className="h-3 w-3" /> FastAPI
                      </PillBadge>
                    ) : (
                      <PillBadge variant="warning">
                        <WifiOff className="h-3 w-3" /> Local
                      </PillBadge>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={handleCopyReport}
                      icon={<Copy className="h-3.5 w-3.5" />}
                    >
                      Copy
                    </Button>
                  </div>
                }
              />
              <div className="py-2 flex justify-center">
                <RiskGauge score={result.riskScore} classification={result.classification} />
              </div>
              <div className="grid grid-cols-3 gap-2 pt-4">
                <div className="rounded-lg bg-[#22C55E]/10 border border-[#22C55E]/25 p-2.5 text-center">
                  <p className="text-lg font-mono font-bold text-[#22C55E]">{passCount}</p>
                  <p className="text-[10px] uppercase tracking-wider text-vyra-muted">Pass</p>
                </div>
                <div className="rounded-lg bg-[#F59E0B]/10 border border-[#F59E0B]/25 p-2.5 text-center">
                  <p className="text-lg font-mono font-bold text-[#F59E0B]">{warnCount}</p>
                  <p className="text-[10px] uppercase tracking-wider text-vyra-muted">Warning</p>
                </div>
                <div className="rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 p-2.5 text-center">
                  <p className="text-lg font-mono font-bold text-[#EF4444]">{failCount}</p>
                  <p className="text-[10px] uppercase tracking-wider text-vyra-muted">Fail</p>
                </div>
              </div>
            </Card>

            {/* URL Component Dissection */}
            <Card className="lg:col-span-8">
              <CardHeader
                title="URL Component Dissection"
                description={
                  engineSource === 'backend'
                    ? 'Parsed by FastAPI backend (/api/analyze/url) and saved to SQLite'
                    : 'Parsed locally via window.URL without making any outbound HTTP/DNS request'
                }
                action={<PillBadge variant="neutral">{result.parsed.length} chars</PillBadge>}
              />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                {[
                  { label: 'Protocol', value: result.parsed.protocol },
                  { label: 'Hostname', value: result.parsed.hostname },
                  { label: 'Port', value: result.parsed.port },
                  { label: 'Subdomain Levels', value: String(result.parsed.subdomainCount) },
                  { label: 'Pathname', value: result.parsed.pathname },
                  { label: 'Query String', value: result.parsed.search },
                  { label: 'Query Parameters', value: String(result.parsed.queryParamCount) },
                  { label: 'Hash Fragment', value: result.parsed.hash },
                ].map((field) => (
                  <div
                    key={field.label}
                    className="rounded-lg bg-vyra-bg border border-vyra-border p-3"
                  >
                    <p className="text-[10px] uppercase tracking-wider text-vyra-muted">
                      {field.label}
                    </p>
                    <p className="font-mono text-vyra-text mt-1 break-all">{field.value}</p>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          {/* Recommendations (from backend) */}
          {recommendations.length > 0 && (
            <Card>
              <CardHeader
                title="Security Recommendations"
                description="Actionable guidance generated from triggered URL indicators"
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

          {/* Individual Checks List */}
          <Card>
            <CardHeader
              title="Security Verification Checks"
              description="Individual structural heuristics evaluated as PASS, WARNING, or FAIL"
            />
            <div className="divide-y divide-vyra-border/70">
              {result.checks.map((check) => (
                <div
                  key={check.id}
                  className="py-3.5 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2.5">
                      <CheckStatusBadge status={check.status} />
                      <span className="text-sm font-medium text-vyra-text">{check.name}</span>
                    </div>
                    <p className="text-xs text-vyra-muted leading-relaxed">{check.detail}</p>
                  </div>
                  <span className="font-mono text-xs text-vyra-muted shrink-0">
                    {check.impact > 0 ? `+${check.impact} risk` : '0 risk'}
                  </span>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
