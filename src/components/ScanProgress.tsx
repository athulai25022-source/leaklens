import { Loader2 } from 'lucide-react';
import type { Progress } from '../useScanner';
import { Card } from './ui';

export function ScanProgress({ progress, title }: { progress: Progress; title: string }) {
  const pct = progress.total === 0 ? 100 : Math.round((progress.done / progress.total) * 100);
  const label = progress.phase === 'reading' ? 'Reading files' : 'Analyzing code';
  return (
    <Card className="p-gutter-lg flex flex-col gap-gutter-md" as="section">
      <header className="flex items-center gap-gutter-sm">
        <Loader2 size={18} className="text-primary animate-spin" aria-hidden="true" />
        <h2 className="font-title text-title-md text-on-surface">{title}</h2>
      </header>
      <div className="flex items-baseline justify-between gap-gutter-sm font-mono text-mono-sm text-on-surface-variant tabular-nums">
        <span>{label} · {progress.done} / {progress.total}</span>
        <span>{pct}%</span>
      </div>
      <div
        className="w-full h-2.5 bg-surface-container-lowest rounded-xs overflow-hidden border border-outline-variant"
        role="progressbar"
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={`${label} progress`}
      >
        <div className="h-full bg-primary rounded-xs transition-[width] duration-surface-enter" style={{ width: `${pct}%` }} />
      </div>
      <p className="font-mono text-mono-sm text-on-surface-variant truncate" aria-live="polite">
        {progress.currentFile ?? ' '}
      </p>
      <p className="font-body text-body-sm text-on-surface-variant border-t border-outline-variant pt-gutter-sm">
        Files are read in this browser tab only. Nothing is uploaded and no code is executed.
      </p>
    </Card>
  );
}
