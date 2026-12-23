import React from 'react';
import { HelpCircle } from 'lucide-react';
import { AnalysisModeTag } from '../../types';
import { ModeBadge } from './Badge';
import { Tooltip } from './EmptyState';

export function PageHeader({
  title,
  description,
  modeTag,
  honestScope,
  actions,
}: {
  title: string;
  description: string;
  modeTag?: AnalysisModeTag;
  honestScope?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-5 border-b border-vyra-border">
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-vyra-text">
            {title}
          </h1>
          {modeTag && <ModeBadge mode={modeTag} />}
          {honestScope && (
            <Tooltip content={honestScope}>
              <span className="inline-flex items-center text-vyra-muted hover:text-vyra-text cursor-help">
                <HelpCircle className="h-4 w-4" />
              </span>
            </Tooltip>
          )}
        </div>
        <p className="text-sm text-vyra-muted max-w-3xl">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}
