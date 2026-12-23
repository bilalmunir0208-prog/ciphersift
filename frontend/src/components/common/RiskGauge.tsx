import React from 'react';
import { RiskClassification } from '../../types';
import { RiskBadge } from './Badge';

export function RiskGauge({
  score,
  classification,
  label = 'Risk Score',
  size = 132,
}: {
  score: number;
  classification: RiskClassification;
  label?: string;
  size?: number;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const colorMap: Record<RiskClassification, string> = {
    Safe: '#22C55E',
    Low: '#38BDF8',
    Medium: '#F59E0B',
    High: '#F87171',
    Critical: '#EF4444',
  };
  const strokeColor = colorMap[classification];

  return (
    <div className="flex flex-col items-center justify-center gap-3">
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="#1b2634"
            strokeWidth={strokeWidth}
            fill="none"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={strokeColor}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            fill="none"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset 0.6s ease, stroke 0.3s ease' }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-bold font-mono tracking-tight text-white">
            {clamped}
          </span>
          <span className="text-[11px] uppercase tracking-wider text-[#94a3b8]">{label}</span>
        </div>
      </div>
      <RiskBadge level={classification} />
    </div>
  );
}
