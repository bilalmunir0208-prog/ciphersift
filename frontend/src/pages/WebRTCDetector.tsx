import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Eraser,
  Info,
  Play,
  Radio,
  ShieldAlert,
  ShieldCheck,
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
  CandidateCategory,
  isWebRTCSupported,
  runLocalWebRTCLeakTest,
  WebRTCInspectionResult,
} from '../services/webrtcAnalyzer';
import { classifyRiskScore, copyToClipboard, riskToStatus } from '../utils/formatters';

export function WebRTCDetector() {
  const { addScanRecord } = useAppContext();
  const { notify } = useToast();

  const webrtcSupported = useMemo(() => isWebRTCSupported(), []);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<WebRTCInspectionResult | null>(null);

  const handleStartTest = async () => {
    setRunning(true);
    try {
      const inspection = await runLocalWebRTCLeakTest(2600);
      setResult(inspection);

      const classification = classifyRiskScore(inspection.riskScore);
      addScanRecord({
        moduleId: 'webrtc',
        moduleName: 'WebRTC Leak Detector',
        target: `Local ICE Candidate Audit (${inspection.candidates.length} candidate${inspection.candidates.length === 1 ? '' : 's'})`,
        riskScore: inspection.riskScore,
        classification,
        status: riskToStatus(classification),
        summary: `${inspection.exposureLevel}. Peer connection closed locally; no addresses transmitted.`,
        findings: [
          `Exposure Assessment: ${inspection.exposureLevel}`,
          `Candidates Discovered: ${inspection.candidates.length}`,
          `RTCPeerConnection Cleanup: ${inspection.cleanedUp ? 'Verified Closed' : 'Pending'}`,
        ],
        modeTag: 'WebRTC Local Probe',
      });

      notify(
        inspection.riskScore >= 45 ? 'warning' : 'success',
        'WebRTC inspection finished',
        `${inspection.exposureLevel} (${inspection.candidates.length} candidate${inspection.candidates.length === 1 ? '' : 's'})`
      );
    } catch (err) {
      notify('error', 'WebRTC probe failed', err instanceof Error ? err.message : undefined);
    } finally {
      setRunning(false);
    }
  };

  const badgeForCategory = (cat: CandidateCategory) => {
    if (cat === 'Public IP') return <PillBadge variant="critical">{cat}</PillBadge>;
    if (cat === 'Private LAN IP') return <PillBadge variant="warning">{cat}</PillBadge>;
    if (cat === 'mDNS Obfuscated') return <PillBadge variant="success">{cat}</PillBadge>;
    return <PillBadge variant="neutral">{cat}</PillBadge>;
  };

  const counts = useMemo(() => {
    const list = result?.candidates ?? [];
    return {
      mdns: list.filter((c) => c.category === 'mDNS Obfuscated').length,
      privateIp: list.filter((c) => c.category === 'Private LAN IP').length,
      publicIp: list.filter((c) => c.category === 'Public IP').length,
    };
  }, [result]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="WebRTC Leak Detector"
        description="Inspect browser RTCPeerConnection ICE candidate exposure locally to evaluate private IP, public candidate, and mDNS obfuscation behavior."
        modeTag="WebRTC Local Probe"
        honestScope="Runs a purely local RTCPeerConnection with empty iceServers (zero external STUN requests) and closes the connection immediately."
      />

      <AlertBanner variant="info" title="Browser Privacy Limitations & Zero-Transmission Policy">
        Modern browsers (Chrome, Firefox, Safari, Edge, Brave) increasingly conceal raw local IPs
        using ephemeral <strong className="text-[#F4F4F5]">mDNS (.local)</strong> hostnames. To uphold
        CipherSift&apos;s zero-external-network guarantee, this test does <strong className="text-[#F4F4F5]">not</strong> contact
        external STUN/TURN servers and therefore does not promise to discover your external NAT public IP.
        No candidate addresses are ever transmitted off your device.
      </AlertBanner>

      {/* Control & Capability Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Card className="lg:col-span-5 space-y-4">
          <CardHeader
            title="WebRTC Probe Controls"
            description="Initialize a temporary local RTCPeerConnection and tear it down after gathering"
          />

          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">Browser WebRTC Support</span>
              {webrtcSupported ? (
                <PillBadge variant="success">Supported</PillBadge>
              ) : (
                <PillBadge variant="warning">Unavailable / Blocked</PillBadge>
              )}
            </div>
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">External STUN/TURN Servers</span>
              <span className="font-mono text-[#22C55E]">None (iceServers: [])</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-vyra-muted">Peer Connection Lifecycle</span>
              <span className="font-mono text-vyra-text">
                {running ? 'Gathering...' : result?.cleanedUp ? 'Closed & Cleaned Up' : 'Idle'}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <Button
              variant="primary"
              loading={running}
              onClick={handleStartTest}
              icon={<Play className="h-4 w-4" />}
            >
              {running ? 'Inspecting ICE Candidates...' : 'Start Local WebRTC Test'}
            </Button>
            <Button
              variant="secondary"
              disabled={!result || running}
              onClick={() => setResult(null)}
              icon={<Eraser className="h-4 w-4" />}
            >
              Reset
            </Button>
          </div>
        </Card>

        {/* Exposure Assessment */}
        <Card className="lg:col-span-7 space-y-4">
          <CardHeader
            title="Exposure Summary"
            description="Classification of discovered local ICE candidates"
            action={
              result && (
                <PillBadge
                  variant={
                    result.exposureLevel === 'Public Candidate Observed'
                      ? 'critical'
                      : result.exposureLevel === 'Local LAN Exposed'
                        ? 'warning'
                        : 'success'
                  }
                >
                  {result.exposureLevel}
                </PillBadge>
              )
            }
          />

          {!result ? (
            <EmptyState
              icon={<Radio className="h-5 w-5" />}
              title="Ready to Inspect Browser WebRTC Stack"
              description="Click Start Local WebRTC Test to gather ICE candidates from RTCPeerConnection and immediately close the peer connection."
            />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-3">
                <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-center">
                  <p className="text-2xl font-mono font-bold text-[#22C55E]">{counts.mdns}</p>
                  <p className="text-[11px] text-vyra-muted mt-1">mDNS (.local)</p>
                </div>
                <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-center">
                  <p className="text-2xl font-mono font-bold text-[#F59E0B]">{counts.privateIp}</p>
                  <p className="text-[11px] text-vyra-muted mt-1">Private LAN IP</p>
                </div>
                <div className="rounded-xl bg-vyra-bg border border-vyra-border p-3.5 text-center">
                  <p className="text-2xl font-mono font-bold text-[#EF4444]">{counts.publicIp}</p>
                  <p className="text-[11px] text-vyra-muted mt-1">Public IP</p>
                </div>
              </div>

              <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 flex items-start gap-3">
                {result.riskScore >= 45 ? (
                  <ShieldAlert className="h-5 w-5 text-[#F59E0B] shrink-0 mt-0.5" />
                ) : (
                  <ShieldCheck className="h-5 w-5 text-[#22C55E] shrink-0 mt-0.5" />
                )}
                <div className="space-y-1 text-xs">
                  <p className="font-semibold text-vyra-text">{result.exposureLevel}</p>
                  <p className="text-vyra-muted leading-relaxed">{result.browserNote}</p>
                  <p className="text-[11px] font-mono text-vyra-muted pt-1 flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#22C55E]" />
                    Completed in {result.durationMs} ms · RTCPeerConnection closed cleanly
                  </p>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* Discovered Candidates Table */}
      {result && (
        <Card>
          <CardHeader
            title="Discovered ICE Candidates"
            description="Addresses surfaced locally by RTCPeerConnection.onicecandidate"
          />
          {result.candidates.length === 0 ? (
            <AlertBanner variant="success" title="No ICE Candidates Exposed">
              Your browser surfaced zero local ICE candidate addresses during the local probe.
            </AlertBanner>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-vyra-border text-[11px] uppercase tracking-wider text-vyra-muted">
                    <th className="pb-2.5 pr-3">Candidate Address</th>
                    <th className="pb-2.5 pr-3">Classification</th>
                    <th className="pb-2.5 pr-3">ICE Type</th>
                    <th className="pb-2.5 pr-3">Protocol / Port</th>
                    <th className="pb-2.5 text-right">Copy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vyra-border/60">
                  {result.candidates.map((cand) => (
                    <tr key={cand.id} className="hover:bg-[#121c27]/50">
                      <td className="py-3 pr-3 font-mono text-vyra-text break-all">
                        {cand.address}
                      </td>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        {badgeForCategory(cand.category)}
                      </td>
                      <td className="py-3 pr-3 font-mono text-vyra-muted uppercase">
                        {cand.candidateType}
                      </td>
                      <td className="py-3 pr-3 font-mono text-vyra-muted">
                        {cand.protocol} :{cand.port}
                      </td>
                      <td className="py-3 text-right">
                        <button
                          type="button"
                          onClick={async () => {
                            const ok = await copyToClipboard(cand.address);
                            notify(ok ? 'success' : 'error', ok ? 'Address copied locally' : 'Copy failed');
                          }}
                          className="p-1.5 rounded-lg text-vyra-muted hover:text-vyra-text hover:bg-vyra-bg"
                          aria-label="Copy candidate address"
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {/* Privacy Education Grid */}
      <Card>
        <CardHeader
          title="Understanding WebRTC Candidate Privacy"
          description="How browsers mitigate local IP enumeration"
          action={<Info className="h-4 w-4 text-[#2dd4bf]" />}
        />
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-1.5">
            <p className="font-semibold text-[#22C55E]">mDNS Obfuscated (.local)</p>
            <p className="text-vyra-muted leading-relaxed">
              Modern Chromium, Firefox, and Safari replace local LAN IPs with random UUIDs ending in{' '}
              <code className="font-mono text-vyra-text">.local</code>, preventing websites from fingerprinting
              your private subnet.
            </p>
          </div>
          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-1.5">
            <p className="font-semibold text-[#F59E0B]">Private LAN IP (RFC1918)</p>
            <p className="text-vyra-muted leading-relaxed">
              Addresses such as <code className="font-mono text-vyra-text">192.168.x.x</code> or{' '}
              <code className="font-mono text-vyra-text">10.x.x.x</code> reveal internal network topology if mDNS
              concealment is disabled or microphone/camera permissions are granted.
            </p>
          </div>
          <div className="rounded-xl bg-vyra-bg border border-vyra-border p-4 space-y-1.5">
            <p className="font-semibold text-[#EF4444]">Public / Routable Candidate</p>
            <p className="text-vyra-muted leading-relaxed">
              Occurs when a host interface carries a routable IP directly (e.g., IPv6 without privacy
              extensions) or when an active STUN server returns server-reflexive (srflx) candidates.
            </p>
          </div>
        </div>
      </Card>
    </div>
  );
}
