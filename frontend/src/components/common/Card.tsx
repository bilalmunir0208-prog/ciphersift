import React from 'react';

interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  hoverable?: boolean;
  padding?: 'none' | 'sm' | 'md' | 'lg';
}

export function Card({
  children,
  className = '',
  hoverable = false,
  padding = 'md',
  ...props
}: CardProps) {
  const padMap = {
    none: '',
    sm: 'p-4',
    md: 'p-5',
    lg: 'p-6',
  };

  return (
    <div
      className={`rounded-xl bg-vyra-card border border-vyra-border shadow-vyra-card ${
        hoverable
          ? 'transition-all duration-200 hover:border-[#14b8a6]/45 hover:bg-vyra-cardHover'
          : ''
      } ${padMap[padding]} ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  description,
  action,
  className = '',
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={`flex flex-wrap items-start justify-between gap-3 mb-4 ${className}`}>
      <div>
        <h3 className="text-sm font-semibold text-vyra-text tracking-tight">{title}</h3>
        {description && <p className="text-xs text-vyra-muted mt-0.5">{description}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}
