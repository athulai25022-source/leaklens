import { ChevronRight } from 'lucide-react';
import type { Finding } from '../scanner/types';
import { ConfidenceBadge, SeverityBadge } from './ui';

export function FindingRow({ finding, onOpen, extra }: { finding: Finding; onOpen: (f: Finding) => void; extra?: React.ReactNode }) {
  return (
    <li>
      <button
        type="button"
        onClick={() => onOpen(finding)}
        className="w-full text-left flex flex-wrap items-center justify-between gap-x-gutter-md gap-y-gutter-xs px-gutter-md py-gutter-sm hover:bg-surface-container-high focus-visible:bg-surface-container-high transition-colors duration-state-change"
      >
        <div className="flex flex-col gap-gutter-xs min-w-0 flex-1 basis-56">
          <span className="font-title text-title-md text-on-surface">{finding.title}</span>
          <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums break-all">
            {finding.file} · Line {finding.line} · {finding.ruleId}
            {finding.related.length > 0 && ` · +${finding.related.length} related`}
          </span>
        </div>
        <div className="flex items-center gap-gutter-sm shrink-0">
          {extra}
          <span className="hidden sm:inline-flex"><ConfidenceBadge confidence={finding.confidence} /></span>
          <SeverityBadge severity={finding.severity} />
          <ChevronRight size={16} className="text-on-surface-variant" aria-hidden="true" />
        </div>
      </button>
    </li>
  );
}
