import React from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

interface AlertBannerProps {
  variant?: 'info' | 'warning' | 'critical' | 'success';
  title?: string;
  children: React.ReactNode;
  className?: string;
}

export function AlertBanner({
  variant = 'info',
  title,
  children,
  className = '',
}: AlertBannerProps) {
  const styles = {
    info: {
      box: 'bg-[#0d141c] border-[#1b2634] text-[#A1A1AA]',
      icon: <Info className="h-4 w-4 text-[#2dd4bf] shrink-0 mt-0.5" />,
      title: 'text-[#F4F4F5]',
    },
    warning: {
      box: 'bg-[#F59E0B]/10 border-[#F59E0B]/30 text-[#FDE68A]/90',
      icon: <AlertTriangle className="h-4 w-4 text-[#F59E0B] shrink-0 mt-0.5" />,
      title: 'text-[#FBBF24]',
    },
    critical: {
      box: 'bg-[#EF4444]/10 border-[#EF4444]/35 text-[#FECACA]/90',
      icon: <ShieldAlert className="h-4 w-4 text-[#EF4444] shrink-0 mt-0.5" />,
      title: 'text-[#F87171]',
    },
    success: {
      box: 'bg-[#22C55E]/10 border-[#22C55E]/30 text-[#BBF7D0]/90',
      icon: <CheckCircle2 className="h-4 w-4 text-[#22C55E] shrink-0 mt-0.5" />,
      title: 'text-[#4ADE80]',
    },
  };

  const current = styles[variant];

  return (
    <div
      className={`rounded-xl border px-4 py-3 flex items-start gap-3 text-xs leading-relaxed ${current.box} ${className}`}
    >
      {current.icon}
      <div className="min-w-0 flex-1">
        {title && <p className={`font-semibold text-xs mb-0.5 ${current.title}`}>{title}</p>}
        <div>{children}</div>
      </div>
    </div>
  );
}
