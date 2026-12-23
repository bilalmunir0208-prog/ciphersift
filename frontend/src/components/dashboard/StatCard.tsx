import React from 'react';
import { Card } from '../common/Card';

export function StatCard({
  label,
  value,
  subtext,
  icon,
  accentColor = '#14b8a6',
}: {
  label: string;
  value: string | number;
  subtext: string;
  icon: React.ReactNode;
  accentColor?: string;
}) {
  return (
    <Card hoverable className="relative overflow-hidden">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1.5">
          <p className="text-xs font-medium text-vyra-muted">{label}</p>
          <p className="text-2xl sm:text-3xl font-bold font-mono tracking-tight text-vyra-text">
            {value}
          </p>
          <p className="text-[11px] text-vyra-muted">{subtext}</p>
        </div>
        <div
          className="h-10 w-10 rounded-xl border flex items-center justify-center shrink-0"
          style={{
            backgroundColor: `${accentColor}1A`,
            borderColor: `${accentColor}40`,
            color: accentColor,
          }}
        >
          {icon}
        </div>
      </div>
    </Card>
  );
}
