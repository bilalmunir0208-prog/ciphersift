import React, { useMemo } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cpu,
  FileSearch,
  Fingerprint,
  Gauge,
  Globe,
  Image,
  Lock,
  MailWarning,
  Radio,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { ActivityTimelineChart, ThreatDistributionChart } from '../components/charts/ThreatCharts';
import { AlertBanner } from '../components/common/AlertBanner';
import { ModeBadge, PillBadge, RiskBadge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Card, CardHeader } from '../components/common/Card';
import { CipherSiftMark } from '../components/common/CipherSiftMark';
import { EmptyState } from '../components/common/EmptyState';
import { StatCard } from '../components/dashboard/StatCard';
import { TypewriterTagline } from '../components/dashboard/TypewriterTagline';
import { DEMO_ACTIVITY_TIMELINE, TOOLS_META } from '../data/demoData';
import { useAppContext } from '../hooks/useAppContext';
import { ModuleId } from '../types';
import { detectBrowserCapabilities } from '../utils/capabilities';
import { formatTimestamp, truncateText } from '../utils/formatters';

const TOOL_ICONS: Record<ModuleId, React.ReactNode> = {
  phishing: <ShieldAlert className="h-4 w-4" />,
  url: <Globe className="h-4 w-4" />,
  email: <MailWarning className="h-4 w-4" />,
  steganography: <Image className="h-4 w-4" />,
  deepfake: <FileSearch className="h-4 w-4" />,
  webrtc: <Radio className="h-4 w-4" />,
  hash: <Fingerprint className="h-4 w-4" />,
  encryption: <Lock className="h-4 w-4" />,
};

export function Dashboard() {
  const { history, settings } = useAppContext();
  const capabilities = useMemo(() => detectBrowserCapabilities(), []);

  const stats = useMemo(() => {
    const total = history.length;
    const threats = history.filter(
      (h) => h.classification === 'High' || h.classification === 'Critical'
    ).length;
    const safe = history.filter(
      (h) => h.classification === 'Safe' || h.status === 'Safe' || h.status === 'Completed'
    ).length;
    const avgRisk =
      total > 0 ? Math.round(history.reduce((sum, h) => sum + h.riskScore, 0) / total) : 0;
    const demoCount = history.filter((h) => h.isDemo).length;
    return { total, threats, safe, avgRisk, demoCount };
  }, [history]);

  const distributionData = useMemo(() => {
    const counts = {
      Safe: 0,
      Low: 0,
      Medium: 0,
      High: 0,
      Critical: 0,
    };
    history.forEach((item) => {
      counts[item.classification] += 1;
    });
    return [
      { name: 'Safe', value: counts.Safe, color: '#22C55E' },
      { name: 'Low Risk', value: counts.Low, color: '#38BDF8' },
      { name: 'Medium Risk', value: counts.Medium, color: '#F59E0B' },
      { name: 'High Risk', value: counts.High, color: '#F87171' },
      { name: 'Critical', value: counts.Critical, color: '#EF4444' },
    ];
  }, [history]);

  const timelineData = useMemo(() => {
    const liveCount = history.filter((h) => !h.isDemo).length;
    const liveThreats = history.filter(
      (h) => !h.isDemo && (h.classification === 'High' || h.classification === 'Critical')
    ).length;
    return DEMO_ACTIVITY_TIMELINE.map((pt, idx) =>
      idx === DEMO_ACTIVITY_TIMELINE.length - 1
        ? {
            ...pt,
            day: 'Today',
            scans: (settings.showDemoSeedData ? pt.scans : 0) + liveCount,
            threats: (settings.showDemoSeedData ? pt.threats : 0) + liveThreats,
          }
        : pt
    );
  }, [history, settings.showDemoSeedData]);

  const recentScans = history.slice(0, 6);
  const supportedCaps = capabilities.filter((c) => c.supported).length;

  return (
    <div className="space-y-6">
      {/* Prominent Parrot-Styled CipherSift Hero Banner */}
      <Card
        padding="lg"
        className="vyra-grid-bg relative overflow-hidden border-[#14b8a6]/30 bg-[#0d141c] shadow-vyra-glow"
      >
        <div className="relative z-10 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-6 py-2">
          <div className="space-y-3.5 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2">
              <PillBadge variant="accent">CipherSift Command Center</PillBadge>
              <PillBadge variant="success">8 Security &amp; Forensics Modules</PillBadge>
              {stats.demoCount > 0 && (
                <PillBadge variant="warning">Includes {stats.demoCount} Demo Seed Records</PillBadge>
              )}
            </div>

            <div className="flex items-center gap-4">
              <CipherSiftMark className="h-14 w-14 sm:h-16 sm:w-16 shrink-0 drop-shadow-[0_0_18px_rgba(20,184,166,0.4)]" />
              <div className="space-y-1 min-w-0">
                <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold tracking-tight text-white">
                  Cipher<span className="text-[#2dd4bf]">Sift</span>
                </h1>
                <TypewriterTagline />
              </div>
            </div>

            <p className="text-sm text-vyra-muted leading-relaxed max-w-2xl">
              Cyber Threat Intelligence &amp; Digital Forensics Workspace powered by FastAPI + SQLite
              analytics alongside client-side Web Crypto API, HTML5 Canvas LSB, and WebRTC diagnostics.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <Link to="/phishing">
              <Button variant="primary" size="lg" icon={<ShieldAlert className="h-4 w-4" />}>
                Launch Phishing Scan
              </Button>
            </Link>
            <Link to="/encryption">
              <Button variant="secondary" size="lg" icon={<Lock className="h-4 w-4" />}>
                AES-256-GCM Lab
              </Button>
            </Link>
          </div>
        </div>
      </Card>

      {stats.demoCount > 0 && (
        <AlertBanner variant="info" title="Workspace Preview Data Notice">
          Overview metrics, the weekly activity timeline, and entries marked{' '}
          <span className="text-[#F4F4F5] font-medium">DEMO</span> use realistic sample data for
          live workspace preview. Run any tool below to log active scans, or toggle preview seed data in{' '}
          <Link to="/settings" className="text-[#2dd4bf] hover:underline font-medium">
            Settings
          </Link>
          .
        </AlertBanner>
      )}

      {/* KPI Metrics Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          label="Total Analyses"
          value={stats.total}
          subtext={
            stats.demoCount > 0
              ? `${stats.total - stats.demoCount} live · ${stats.demoCount} demo`
              : 'Recorded locally in browser'
          }
          icon={<Activity className="h-5 w-5" />}
          accentColor="#14b8a6"
        />
        <StatCard
          label="Threats Detected"
          value={stats.threats}
          subtext="High & Critical classifications"
          icon={<ShieldAlert className="h-5 w-5" />}
          accentColor="#EF4444"
        />
        <StatCard
          label="Safe / Clean Results"
          value={stats.safe}
          subtext="Low-risk & verified operations"
          icon={<ShieldCheck className="h-5 w-5" />}
          accentColor="#22C55E"
        />
        <StatCard
          label="Average Risk Score"
          value={`${stats.avgRisk}/100`}
          subtext="Mean score across tracked scans"
          icon={<Gauge className="h-5 w-5" />}
          accentColor="#F59E0B"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <Card className="lg:col-span-5">
          <CardHeader
            title="Threat Risk Distribution"
            description="Breakdown across local & demo scan classifications"
            action={<PillBadge variant="neutral">Live + Demo</PillBadge>}
          />
          <ThreatDistributionChart data={distributionData} />
        </Card>

        <Card className="lg:col-span-7">
          <CardHeader
            title="Security Activity Timeline"
            description="7-day analysis volume vs flagged high-risk events (Mon–Sat demo baseline, Today live)"
            action={<PillBadge variant="warning">Demo Baseline</PillBadge>}
          />
          <ActivityTimelineChart data={timelineData} />
        </Card>
      </div>

      {/* Quick Access to All Eight Tools */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-vyra-text">Security & Forensics Modules</h2>
            <p className="text-xs text-vyra-muted">
              Every module clearly distinguishes native browser APIs from heuristic or experimental analysis.
            </p>
          </div>
          <span className="text-xs font-mono text-vyra-muted hidden sm:inline">8 MODULES READY</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {TOOLS_META.map((tool) => (
            <Link key={tool.id} to={tool.route} className="group block">
              <Card hoverable className="h-full flex flex-col justify-between gap-4">
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="h-9 w-9 rounded-lg bg-[#14b8a6]/12 border border-[#14b8a6]/30 flex items-center justify-center text-[#2dd4bf] group-hover:bg-[#14b8a6]/20 transition-colors">
                      {TOOL_ICONS[tool.id]}
                    </div>
                    <ModeBadge mode={tool.modeTag} />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-vyra-text group-hover:text-[#2dd4bf] transition-colors">
                      {tool.name}
                    </h3>
                    <p className="text-xs text-vyra-muted mt-1 leading-relaxed">
                      {tool.description}
                    </p>
                  </div>
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-vyra-border/70 text-xs font-medium text-[#2dd4bf]">
                  <span>Open Module</span>
                  <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-1" />
                </div>
              </Card>
            </Link>
          ))}
        </div>
      </div>

      {/* Recent Scan History + System Capability Status */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <Card className="lg:col-span-7">
          <CardHeader
            title="Recent Analysis History"
            description="Sanitized local logs (passwords, keys, and raw message secrets are never stored)"
            action={
              <Link to="/history">
                <Button variant="ghost" size="sm" icon={<ArrowRight className="h-3.5 w-3.5" />}>
                  View All
                </Button>
              </Link>
            }
          />

          {recentScans.length === 0 ? (
            <EmptyState
              icon={<Activity className="h-5 w-5" />}
              title="No scan records yet"
              description="Run any of the eight CipherSift tools to populate your local browser scan log."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-vyra-border text-[11px] uppercase tracking-wider text-vyra-muted">
                    <th className="pb-2.5 font-medium">Module</th>
                    <th className="pb-2.5 font-medium">Target</th>
                    <th className="pb-2.5 font-medium">Score</th>
                    <th className="pb-2.5 font-medium">Status</th>
                    <th className="pb-2.5 font-medium text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vyra-border/60 text-xs">
                  {recentScans.map((entry) => (
                    <tr key={entry.id} className="hover:bg-[#121c27]/60 transition-colors">
                      <td className="py-3 pr-3 font-medium text-vyra-text whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span>{entry.moduleName}</span>
                          {entry.isDemo && (
                            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-[#1b2634] text-[#A1A1AA]">
                              DEMO
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 pr-3 text-vyra-muted max-w-[200px] truncate">
                        {truncateText(entry.target, 34)}
                      </td>
                      <td className="py-3 pr-3 font-mono font-semibold text-vyra-text">
                        {entry.riskScore}
                      </td>
                      <td className="py-3 pr-3">
                        <RiskBadge level={entry.classification} />
                      </td>
                      <td className="py-3 text-right text-vyra-muted whitespace-nowrap">
                        {formatTimestamp(entry.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader
            title="System Capability Status"
            description="Live browser API diagnostics powering local forensics"
            action={
              <PillBadge variant={supportedCaps === capabilities.length ? 'success' : 'warning'}>
                <Cpu className="h-3 w-3" />
                {supportedCaps}/{capabilities.length} Active
              </PillBadge>
            }
          />
          <div className="space-y-2.5">
            {capabilities.map((cap) => (
              <div
                key={cap.id}
                className="rounded-lg bg-vyra-bg/70 border border-vyra-border px-3.5 py-2.5 flex items-start justify-between gap-3"
              >
                <div className="min-w-0">
                  <p className="text-xs font-medium text-vyra-text">{cap.name}</p>
                  <p className="text-[11px] text-vyra-muted mt-0.5 leading-snug">{cap.detail}</p>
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
      </div>
    </div>
  );
}
