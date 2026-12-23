import React from 'react';
import { AnalysisModeTag, CheckStatus, RiskClassification } from '../../types';

export function RiskBadge({ level }: { level: RiskClassification }) {
  const styles: Record<RiskClassification, string> = {
    Safe: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30',
    Low: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
    Medium: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    High: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/35',
    Critical: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/40',
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${styles[level]}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {level}
    </span>
  );
}

export function CheckStatusBadge({ status }: { status: CheckStatus }) {
  const styles: Record<CheckStatus, string> = {
    PASS: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30',
    WARNING: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    FAIL: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold tracking-wider border ${styles[status]}`}
    >
      {status}
    </span>
  );
}

export function ModeBadge({ mode }: { mode: AnalysisModeTag }) {
  const isReal =
    mode === 'Real Web Crypto' ||
    mode === 'Canvas LSB' ||
    mode === 'WebRTC Local Probe' ||
    mode === 'Browser API' ||
    mode === 'FastAPI Backend';

  const style = isReal
    ? 'bg-[#14b8a6]/12 text-[#2dd4bf] border-[#14b8a6]/30'
    : mode === 'Experimental Forensics'
      ? 'bg-[#F59E0B]/10 text-[#F59E0B] border-[#F59E0B]/25'
      : 'bg-[#14b8a6]/10 text-[#2dd4bf] border-[#14b8a6]/25';

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${style}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {mode}
    </span>
  );
}

export function PillBadge({
  children,
  variant = 'neutral',
}: {
  children: React.ReactNode;
  variant?: 'neutral' | 'accent' | 'success' | 'warning' | 'critical';
}) {
  const variants = {
    neutral: 'bg-[#1b2634]/75 text-[#94a3b8] border-[#1b2634]',
    accent: 'bg-[#14b8a6]/15 text-[#2dd4bf] border-[#14b8a6]/35',
    success: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30',
    warning: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    critical: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/35',
  };
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-medium border ${variants[variant]}`}
    >
      {children}
    </span>
  );
}
