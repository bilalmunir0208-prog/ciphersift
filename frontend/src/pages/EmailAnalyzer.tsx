import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Eraser,
  Link2,
  MailWarning,
  Paperclip,
  Play,
  Server,
  Sparkles,
  WifiOff,
} from 'lucide-react';
import { AlertBanner } from '../components/common/AlertBanner';
import { PillBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { EmptyState } from '../components/common/EmptyState';
import { PageHeader } from '../components/common/PageHeader';
import { RiskGauge } from '../components/common/RiskGauge';
import { useAppContext } from '../hooks/useAppContext';
import { useToast } from '../hooks/useToast';
import {
  analyzeEmailViaApi,
  ApiValidationError,
  BackendEmailResponse,
} from '../services/api';
import {
  analyzeEmailThreat,
  EmailAnalysisInput,
  EmailAnalysisResult,
  HeaderAuthIndicator,
} from '../services/emailAnalyzer';
import { copyToClipboard, riskToStatus } from '../utils/formatters';

const EMAIL_PRESETS: Array<{ label: string; data: EmailAnalysisInput }> = [
  {
    label: 'BEC Spoofed Invoice',
    data: {
      sender: 'billing@acme-finance.com',
      replyTo: 'payments.urgent@fast-remit.xyz',
      subject: 'URGENT: Overdue Invoice #8821 — Wire Immediately Within 24 Hours',
      body: 'Dear Client,\n\nYour corporate invoice is overdue. Please review the invoice attached and verify your account credentials at http://billing-verify.acme-portal.xyz/pay to prevent account suspension.\n\nRegards,\nAccounts Payable',
      attachmentNames: 'invoice_8821.pdf.exe, remittance_form.docm',
      rawHeaders: `Authentication-Results: mx.example.org;\n  spf=fail (sender IP not authorized);\n  dkim=none;\n  dmarc=fail (p=REJECT)`,
    },
  },
  {
    label: 'Legitimate Team Digest',
    data: {
      sender: 'digest@university-research.edu',
      replyTo: 'digest@university-research.edu',
      subject: 'Weekly Cybersecurity Lab Seminar Schedule',
      body: 'Hello everyone,\n\nJoin us Thursday at 2:00 PM in Lab 4 for the Web Crypto API workshop. Slides are hosted at https://university-research.edu/slides/week09.\n\nBest,\nLab Coordinator',
      attachmentNames: 'seminar_schedule.pdf',
      rawHeaders: `Authentication-Results: mx.university-research.edu;\n  spf=pass;\n  dkim=pass header.d=university-research.edu;\n  dmarc=pass`,
    },
  },
];

const EMPTY_FORM: EmailAnalysisInput = {
  sender: '',
  replyTo: '',
  subject: '',
  body: '',
  attachmentNames: '',
  rawHeaders: '',
};

function mapAuthStatus(rawStatus: string): HeaderAuthIndicator['status'] {
  const s = rawStatus.toLowerCase();
  if (s === 'pass' || s === 'bestguesspass') return 'Observed: Pass';
  if (s === 'fail' || s === 'softfail' || s === 'permerror') return 'Observed: Fail / Softfail';
  if (s === 'neutral' || s === 'none' || s === 'temperror') return 'Observed: Neutral / Present';
  return 'Not Provided in Headers';
}

function mapBackendEmailToResult(
  res: BackendEmailResponse,
  form: EmailAnalysisInput,
  attachments: string[]
): EmailAnalysisResult {
  const headerIndicators: HeaderAuthIndicator[] = (['SPF', 'DKIM', 'DMARC'] as const).map(
    (proto) => {
      const marker = res.auth_markers?.[proto];
      return {
        protocol: proto,
        status: marker ? mapAuthStatus(marker.status) : 'Not Provided in Headers',
        evidence: marker?.evidence ?? `No ${proto} marker found in pasted headers.`,
      };
    }
  );

  const flaggedMap = new Map(res.flagged_urls.map((u) => [u.url, u]));
  const bodyUrls = Array.from(
    new Set(form.body.match(/https?:\/\/[^\s<>'"]+/gi) ?? [])
  );
  const extractedLinks: EmailAnalysisResult['extractedLinks'] = bodyUrls.map((url) => {
    const flagged = flaggedMap.get(url);
    if (flagged) {
      return {
        url,
        suspicious: true,
        reason: `Flagged by FastAPI URL engine (${flagged.verdict}, score ${flagged.risk_score}/100).`,
      };
    }
    return {
      url,
      suspicious: false,
      reason: 'No high-risk URL indicators detected.',
    };
  });
  for (const flagged of res.flagged_urls) {
    if (!extractedLinks.some((l) => l.url === flagged.url)) {
      extractedLinks.push({
        url: flagged.url,
        suspicious: true,
        reason: `Flagged by FastAPI URL engine (${flagged.verdict}, score ${flagged.risk_score}/100).`,
      });
    }
  }

  const attachmentsAnalyzed: EmailAnalysisResult['attachmentsAnalyzed'] = attachments.map(
    (filename) => {
      const lower = filename.toLowerCase();
      const parts = lower.split('.');
      const ext = parts.length > 1 ? `.${parts[parts.length - 1]}` : '';
      const dangerousExts = new Set([
        '.exe', '.scr', '.js', '.jse', '.vbs', '.vbe', '.bat', '.cmd',
        '.ps1', '.hta', '.iso', '.img', '.lnk', '.msi', '.dll', '.com',
      ]);
      const macroExts = new Set(['.docm', '.xlsm', '.pptm', '.dotm', '.xltm']);

      if (parts.length >= 3 && dangerousExts.has(ext)) {
        return {
          filename,
          risk: 'High',
          reason: `Double-extension executable disguised with ${ext}.`,
        };
      }
      if (dangerousExts.has(ext)) {
        return {
          filename,
          risk: 'High',
          reason: `Executable/script attachment (${ext}) flagged as high risk.`,
        };
      }
      if (macroExts.has(ext)) {
        return {
          filename,
          risk: 'Warning',
          reason: `Macro-enabled Office document (${ext}).`,
        };
      }
      return {
        filename,
        risk: 'Safe',
        reason: 'Standard non-executable file extension.',
      };
    }
  );

  const triggeredRules = res.indicators
    .filter((ind) => ind.status !== 'PASS')
    .map((ind) => ({
      id: ind.id,
      category: ind.id.includes('SPF') || ind.id.includes('DKIM') || ind.id.includes('DMARC')
        ? 'Auth Headers'
        : ind.id.includes('REPLY') || ind.id.includes('RETURN') || ind.id.includes('SPOOF')
          ? 'Sender Spoofing'
          : ind.id.includes('ATT') || ind.id.includes('EXT')
            ? 'Attachments'
            : 'Social Engineering',
      title: ind.name,
      description: ind.detail,
      severity: ind.severity,
      weight: ind.weight,
    }));

  return {
    riskScore: res.risk_score,
    classification: res.verdict,
    senderDomain: res.sender_domain,
    replyToDomain: res.reply_to_domain,
    domainMismatch: res.domain_mismatch,
    extractedLinks,
    attachmentsAnalyzed,
    headerIndicators,
    triggeredRules,
    summary: `FastAPI email audit triggered ${triggeredRules.length} indicator(s) (score ${res.risk_score}/100 — ${res.verdict}).`,
    analyzedAt: res.created_at,
  };
}

export function EmailAnalyzer() {
  const {
    addScanRecord,
    addNotification,
    refreshBackendHistory,
    refreshBackendHealth,
  } = useAppContext();
  const { notify } = useToast();

  const [form, setForm] = useState<EmailAnalysisInput>(EMPTY_FORM);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);
  const [recommendations, setRecommendations] = useState<string[]>([]);
  const [engineSource, setEngineSource] = useState<'backend' | 'local' | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.sender.trim() && !form.subject.trim() && !form.body.trim() && !form.rawHeaders.trim()) {
      setError('Enter at least a sender email, subject, headers, or email body to analyze.');
      notify('error', 'Missing email fields', 'Provide sender, subject, headers, or body content.');
      return;
    }

    setError(null);
    setLoading(true);

    const parsedAttachments = form.attachmentNames
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const apiRes = await analyzeEmailViaApi({
        sender: form.sender.trim() || undefined,
        reply_to: form.replyTo.trim() || undefined,
        subject: form.subject.trim() || undefined,
        headers: form.rawHeaders,
        body: form.body,
        attachments: parsedAttachments,
      });

      const mapped = mapBackendEmailToResult(apiRes, form, parsedAttachments);
      setResult(mapped);
      setRecommendations(apiRes.recommendations ?? []);
      setEngineSource('backend');

      void refreshBackendHistory();
      void refreshBackendHealth();

      if (mapped.classification === 'High' || mapped.classification === 'Critical') {
        addNotification({
          title: `${mapped.classification} Risk in Email Threat Analyzer`,
          message: `Sender ${mapped.senderDomain ?? 'unknown'} scored ${mapped.riskScore}/100.`,
          severity: mapped.classification === 'Critical' ? 'critical' : 'warning',
          route: '/history',
        });
      }

      notify(
        mapped.riskScore >= 60 ? 'warning' : 'success',
        'Email analysis complete (FastAPI Backend)',
        `Score ${mapped.riskScore}/100 — ${mapped.classification} · Saved to SQLite`
      );
    } catch (err) {
      if (err instanceof ApiValidationError) {
        setError(err.message);
        notify('error', 'Validation error', err.message);
      } else {
        // Offline / unreachable backend -> seamless local fallback
        const analysis = analyzeEmailThreat(form);
        setResult(analysis);
        setRecommendations([]);
        setEngineSource('local');

        const sanitizedTarget = analysis.senderDomain
          ? `Sender domain: ${analysis.senderDomain}${analysis.domainMismatch ? ' (Reply-To mismatch)' : ''}`
          : `Email heuristic scan (${form.subject.trim() ? 'with subject' : 'body only'})`;

        addScanRecord({
          moduleId: 'email',
          moduleName: 'Email Threat Analyzer',
          target: sanitizedTarget,
          riskScore: analysis.riskScore,
          classification: analysis.classification,
          status: riskToStatus(analysis.classification),
          summary: analysis.summary,
          findings:
            analysis.triggeredRules.length > 0
              ? analysis.triggeredRules.map((r) => `[${r.id}] ${r.title} (+${r.weight})`)
              : ['No heuristic email indicators triggered.'],
          modeTag: 'Heuristic Engine',
        });

        notify(
          analysis.riskScore >= 60 ? 'warning' : 'info',
          'Email analysis complete (Local Fallback)',
          `Backend offline · Score ${analysis.riskScore}/100 — ${analysis.classification}`
        );
        void refreshBackendHealth();
      }
    } finally {
      setLoading(false);
    }
  };

  const handleCopyReport = async () => {
    if (!result) return;
    const report = [
      `CipherSift Email Threat Report (${engineSource === 'backend' ? 'FastAPI Backend' : 'Local Fallback'})`,
      `Risk Score: ${result.riskScore}/100 (${result.classification})`,
      `Sender Domain: ${result.senderDomain ?? 'N/A'} | Reply-To Domain: ${result.replyToDomain ?? 'N/A'}`,
      `Domain Mismatch: ${result.domainMismatch ? 'YES' : 'NO'}`,
      'Header Indicators (Parsed from pasted text only — NOT DNS-verified):',
      ...result.headerIndicators.map((h) => `- ${h.protocol}: ${h.status} (${h.evidence})`),
      'Findings:',
      ...(result.triggeredRules.length > 0
        ? result.triggeredRules.map((r) => `- [${r.id}] ${r.title} (+${r.weight})`)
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
        title="Email Threat Analyzer"
        description="Inspect sender/reply-to alignment, suspicious links, attachment filename risks, social engineering language, and pasted SPF/DKIM/DMARC headers via FastAPI (with offline local fallback)."
        modeTag={engineSource === 'backend' ? 'FastAPI Backend' : 'Heuristic Engine'}
        honestScope="Parses headers and body via FastAPI (/api/analyze/email) when online, or local JS heuristics when offline. SPF/DKIM/DMARC are text-parsed, not live DNS-verified."
      />

      <AlertBanner variant="warning" title="Header Parsing Scope & Privacy Guarantee">
        SPF, DKIM, and DMARC indicators below reflect <strong className="text-[#FDE68A]">only text evidence present in pasted headers</strong>.
        Email body content is <strong className="text-[#FDE68A]">never</strong> saved to Scan History — only sanitized sender metadata and risk findings are persisted.
      </AlertBanner>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Form */}
        <Card className="lg:col-span-7">
          <CardHeader
            title="Email Artifact Inputs"
            description="Enter email metadata, body text, optional attachment filenames, and optional raw headers"
            action={
              <div className="flex flex-wrap gap-1.5">
                {EMAIL_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => {
                      setForm(p.data);
                      setError(null);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-vyra-bg border border-vyra-border text-[11px] text-vyra-muted hover:text-[#2dd4bf] hover:border-[#14b8a6]/40 transition-colors"
                  >
                    <Sparkles className="h-3 w-3" />
                    {p.label}
                  </button>
                ))}
              </div>
            }
          />

          <form onSubmit={handleAnalyze} className="space-y-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Sender Email (From)
                </label>
                <input
                  type="text"
                  value={form.sender}
                  onChange={(e) => setForm({ ...form, sender: e.target.value })}
                  placeholder="billing@company.com"
                  className="w-full h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-vyra-muted mb-1">
                  Reply-To Email (Optional)
                </label>
                <input
                  type="text"
                  value={form.replyTo}
                  onChange={(e) => setForm({ ...form, replyTo: e.target.value })}
                  placeholder="reply@other-domain.xyz"
                  className="w-full h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1">Subject</label>
              <input
                type="text"
                value={form.subject}
                onChange={(e) => setForm({ ...form, subject: e.target.value })}
                placeholder="Subject line..."
                className="w-full h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1">Email Body</label>
              <textarea
                rows={5}
                value={form.body}
                onChange={(e) => setForm({ ...form, body: e.target.value })}
                placeholder="Paste email body content (never persisted to history)..."
                className="w-full p-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1">
                Attachment Filenames (Optional, comma-separated)
              </label>
              <input
                type="text"
                value={form.attachmentNames}
                onChange={(e) => setForm({ ...form, attachmentNames: e.target.value })}
                placeholder="invoice_2026.pdf.exe, statement.xlsm"
                className="w-full h-9 px-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-vyra-muted mb-1">
                Raw Email Headers (Optional — for SPF/DKIM/DMARC token inspection)
              </label>
              <textarea
                rows={3}
                value={form.rawHeaders}
                onChange={(e) => setForm({ ...form, rawHeaders: e.target.value })}
                placeholder="Paste Authentication-Results, Received-SPF, or DKIM-Signature headers..."
                className="w-full p-3 rounded-lg bg-vyra-bg border border-vyra-border text-xs font-mono text-vyra-text placeholder:text-vyra-muted focus:outline-none focus:border-[#14b8a6]/60 resize-y"
              />
            </div>

            {error && <AlertBanner variant="critical">{error}</AlertBanner>}

            <div className="flex flex-wrap gap-2.5 pt-1">
              <Button type="submit" loading={loading} icon={<Play className="h-4 w-4" />}>
                Analyze Email
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setForm(EMPTY_FORM);
                  setResult(null);
                  setRecommendations([]);
                  setEngineSource(null);
                  setError(null);
                }}
                icon={<Eraser className="h-4 w-4" />}
              >
                Clear All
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
          </form>
        </Card>

        {/* Risk & Header Auth Summary */}
        <div className="lg:col-span-5 space-y-5">
          <Card>
            <CardHeader
              title="Email Risk Assessment"
              description="Combined score from spoofing, lure, link, attachment, and header heuristics"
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
                icon={<MailWarning className="h-5 w-5" />}
                title="No Email Analyzed Yet"
                description="Populate the fields on the left or choose a demo preset to inspect spoofing and social engineering indicators."
              />
            ) : (
              <div className="space-y-4">
                <div className="flex justify-center py-2">
                  <RiskGauge score={result.riskScore} classification={result.classification} />
                </div>
                <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-xs space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-vyra-muted">Sender Domain</span>
                    <span className="font-mono text-vyra-text">{result.senderDomain ?? 'N/A'}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-vyra-muted">Reply-To Domain</span>
                    <span className="font-mono text-vyra-text">{result.replyToDomain ?? 'N/A'}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-vyra-muted">Domain Alignment</span>
                    {result.domainMismatch ? (
                      <PillBadge variant="critical">Mismatch Detected</PillBadge>
                    ) : (
                      <PillBadge variant="success">Aligned / Single Sender</PillBadge>
                    )}
                  </div>
                </div>
                <p className="text-xs text-vyra-muted leading-relaxed">{result.summary}</p>
              </div>
            )}
          </Card>

          {result && (
            <Card>
              <CardHeader
                title="Header Evidence (SPF / DKIM / DMARC)"
                description="Parsed strictly from pasted header text — not verified via DNS"
              />
              <div className="space-y-2.5">
                {result.headerIndicators.map((ind) => {
                  const variant =
                    ind.status === 'Observed: Pass'
                      ? 'success'
                      : ind.status === 'Observed: Fail / Softfail'
                        ? 'critical'
                        : ind.status === 'Observed: Neutral / Present'
                          ? 'warning'
                          : 'neutral';
                  return (
                    <div
                      key={ind.protocol}
                      className="rounded-lg bg-vyra-bg border border-vyra-border p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono font-semibold text-vyra-text">
                          {ind.protocol}
                        </span>
                        <PillBadge variant={variant}>{ind.status}</PillBadge>
                      </div>
                      <p className="text-[11px] text-vyra-muted">{ind.evidence}</p>
                    </div>
                  );
                })}
              </div>
            </Card>
          )}
        </div>
      </div>

      {/* Extracted Links, Attachments & Security Findings */}
      {result && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <Card>
              <CardHeader
                title="Extracted Links"
                description={`${result.extractedLinks.length} URL(s) identified in email body`}
              />
              {result.extractedLinks.length === 0 ? (
                <p className="text-xs text-vyra-muted">No URLs found in the email body.</p>
              ) : (
                <div className="space-y-2">
                  {result.extractedLinks.map((lnk, i) => (
                    <div
                      key={i}
                      className="rounded-lg bg-vyra-bg border border-vyra-border p-3 space-y-1"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-xs font-mono text-vyra-text break-all flex items-start gap-1.5">
                          <Link2 className="h-3.5 w-3.5 text-[#2dd4bf] shrink-0 mt-0.5" />
                          {lnk.url}
                        </span>
                        <PillBadge variant={lnk.suspicious ? 'critical' : 'success'}>
                          {lnk.suspicious ? 'Suspicious' : 'Clean'}
                        </PillBadge>
                      </div>
                      <p className="text-[11px] text-vyra-muted">{lnk.reason}</p>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            <Card>
              <CardHeader
                title="Attachment Filename Analysis"
                description={`${result.attachmentsAnalyzed.length} filename(s) evaluated`}
              />
              {result.attachmentsAnalyzed.length === 0 ? (
                <p className="text-xs text-vyra-muted">No attachment filenames supplied.</p>
              ) : (
                <div className="space-y-2">
                  {result.attachmentsAnalyzed.map((att, i) => (
                    <div
                      key={i}
                      className="rounded-lg bg-vyra-bg border border-vyra-border p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono text-vyra-text flex items-center gap-1.5 break-all">
                          <Paperclip className="h-3.5 w-3.5 text-[#2dd4bf] shrink-0" />
                          {att.filename}
                        </span>
                        <PillBadge
                          variant={
                            att.risk === 'High'
                              ? 'critical'
                              : att.risk === 'Warning'
                                ? 'warning'
                                : 'success'
                          }
                        >
                          {att.risk}
                        </PillBadge>
                      </div>
                      <p className="text-[11px] text-vyra-muted">{att.reason}</p>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>

          {recommendations.length > 0 && (
            <Card>
              <CardHeader
                title="Recommended Actions"
                description="Guidance based on header authentication and social engineering triggers"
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

          <Card>
            <CardHeader
              title="Security Findings"
              description="Transparent breakdown of every heuristic rule triggered for this email"
            />
            {result.triggeredRules.length === 0 ? (
              <div className="flex items-center gap-2 text-xs text-[#22C55E]">
                <CheckCircle2 className="h-4 w-4" />
                No email threat indicators triggered.
              </div>
            ) : (
              <div className="space-y-2.5">
                {result.triggeredRules.map((rule) => (
                  <div
                    key={rule.id}
                    className="rounded-xl bg-vyra-bg/70 border border-vyra-border p-4 flex flex-col sm:flex-row sm:items-start justify-between gap-3"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <AlertTriangle className="h-3.5 w-3.5 text-[#2dd4bf]" />
                        <span className="text-xs font-semibold text-vyra-text">{rule.title}</span>
                        <PillBadge variant="neutral">{rule.category}</PillBadge>
                      </div>
                      <p className="text-xs text-vyra-muted">{rule.description}</p>
                      {rule.evidence && (
                        <p className="text-[11px] font-mono text-[#F4F4F5]/85 bg-[#0d141c] border border-vyra-border rounded px-2.5 py-1 inline-block break-all">
                          {rule.evidence}
                        </p>
                      )}
                    </div>
                    <span className="font-mono text-xs font-semibold text-[#2dd4bf] shrink-0">
                      +{rule.weight} pts
                    </span>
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
