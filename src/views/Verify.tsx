import { AlertTriangle, CheckCircle2, CircleDot, FileQuestion, PlusCircle, RotateCcw, X } from 'lucide-react';
import type { ReactNode } from 'react';
import { FindingRow } from '../components/FindingRow';
import { ScanProgress } from '../components/ScanProgress';
import { UploadZone } from '../components/UploadZone';
import { Card, Notice, PageTitle, Tag, btnSecondary, cx } from '../components/ui';
import type { Comparison, ComparisonStatus, Finding, ScanResult } from '../scanner/types';
import type { Progress } from '../useScanner';
import { formatTime } from './Overview';

interface Props {
  baseline: ScanResult;
  rescan: ScanResult | null;
  comparison: Comparison | null;
  progress: Progress | null;
  error: string | null;
  onDismissError: () => void;
  onFiles: (f: FileList) => void;
  onDrop: (dt: DataTransfer) => void;
  onOpen: (f: Finding) => void;
  onAdopt: () => void;
  onClear: () => void;
}

const OUTCOMES: { status: ComparisonStatus; label: string; desc: string; icon: ReactNode; tone: string; tag: 'verified' | 'high' | 'critical' | 'neutral' }[] = [
  {
    status: 'no-longer-detected',
    label: 'No longer detected',
    desc: 'The rule no longer matches this code. Review the change; this is not proof the issue is fixed.',
    icon: <CheckCircle2 size={16} />,
    tone: 'border-verified/40',
    tag: 'verified',
  },
  { status: 'still-present', label: 'Still present', desc: 'The same possible issue is still detected in the updated code.', icon: <CircleDot size={16} />, tone: 'border-high/40', tag: 'high' },
  { status: 'new', label: 'New', desc: 'Detected in the updated code but not in the original scan.', icon: <PlusCircle size={16} />, tone: 'border-critical/40', tag: 'critical' },
  {
    status: 'file-not-rescanned',
    label: 'File not in rescan',
    desc: 'The file was not part of the new upload, so this finding could not be checked.',
    icon: <FileQuestion size={16} />,
    tone: 'border-outline-variant',
    tag: 'neutral',
  },
];

const STEPS = ['Possible issue detected', 'Copy fix prompt', 'Agent applies fix', 'Updated code rescanned', 'Comparison'];

export function Verify(p: Props) {
  // Only the scan steps are observable; the agent steps are implied once updated code is rescanned.
  const stepDone = (i: number) => (i === 0 ? true : i < 4 ? !!p.rescan : !!p.comparison);

  return (
    <>
      <PageTitle title="Fix Verification" subtitle="Upload the updated code to see which possible issues are no longer detected, still present, or new.">
        {p.rescan && <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">Rescanned: {formatTime(p.rescan.finishedAt)}</span>}
      </PageTitle>

      <Card as="section" className="p-gutter-md">
        <ol className="grid grid-cols-1 sm:grid-cols-5 gap-gutter-sm">
          {STEPS.map((s, i) => (
            <li
              key={s}
              className={cx(
                'flex items-center gap-gutter-xs px-gutter-sm py-gutter-sm rounded-sm border font-label text-label-lg',
                stepDone(i) ? 'bg-verified-container/50 border-verified/30 text-on-verified-container' : 'bg-surface-container-low border-outline-variant text-on-surface-variant',
              )}
            >
              <CheckCircle2 size={16} className={stepDone(i) ? 'text-primary' : 'opacity-40'} aria-hidden="true" />
              <span>{s}</span>
              <span className="sr-only">{stepDone(i) ? '(done)' : '(pending)'}</span>
            </li>
          ))}
        </ol>
      </Card>

      {p.error && (
        <Notice icon={<AlertTriangle size={16} />} tone="error">
          <div className="flex items-start justify-between gap-gutter-sm">
            <span role="alert">{p.error}</span>
            <button type="button" onClick={p.onDismissError} aria-label="Dismiss error">
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        </Notice>
      )}

      {p.progress ? (
        <ScanProgress progress={p.progress} title="Rescanning updated code" />
      ) : !p.comparison ? (
        <UploadZone
          title="Upload your updated code"
          description={`Upload the same project folder after your agent applied fixes. It is compared with the current scan (${p.baseline.findings.length} possible issue(s) in ${p.baseline.scannedFiles.length} files). Use the same folder so file paths match.`}
          onFiles={p.onFiles}
          onDrop={p.onDrop}
        />
      ) : (
        <>
          <section className="grid grid-cols-1 sm:grid-cols-2 2xl:grid-cols-4 gap-gutter-md">
            {OUTCOMES.map((o) => (
              <Card key={o.status} className={cx('p-gutter-lg flex flex-col gap-gutter-sm border', o.tone)}>
                <div className="flex items-center justify-between gap-gutter-sm">
                  <span className="flex items-center gap-gutter-xs font-title text-title-md text-on-surface">
                    <span aria-hidden="true">{o.icon}</span>
                    {o.label}
                  </span>
                  <Tag tone={o.tag}>{p.comparison!.counts[o.status]}</Tag>
                </div>
                <p className="font-body text-body-sm text-on-surface-variant">{o.desc}</p>
              </Card>
            ))}
          </section>

          {p.rescan && p.rescan.scannedFiles.length === 0 && (
            <Notice icon={<AlertTriangle size={16} />} tone="error">
              The rescan contained no supported files, so nothing could be compared. Upload the updated project folder.
            </Notice>
          )}

          {OUTCOMES.map((o) => {
            const entries = p.comparison!.entries.filter((e) => e.status === o.status);
            if (entries.length === 0) return null;
            return (
              <Card key={o.status} as="section" className="overflow-hidden">
                <header className="px-gutter-lg py-gutter-sm border-b border-outline-variant flex items-center justify-between">
                  <h2 className="font-title text-title-md text-on-surface">{o.label}</h2>
                  <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">{entries.length}</span>
                </header>
                <ul className="flex flex-col divide-y divide-outline-variant bg-surface-container-low">
                  {entries.map((e) => (
                    <FindingRow key={e.finding.id + o.status} finding={e.current ?? e.finding} onOpen={p.onOpen} />
                  ))}
                </ul>
              </Card>
            );
          })}

          <Notice icon={<AlertTriangle size={16} />}>
            &quot;No longer detected&quot; only means these rules no longer match. Confirm each fix with the tests your agent added, and review new findings before shipping.
          </Notice>

          <div className="flex flex-wrap gap-gutter-sm">
            <button type="button" className={btnSecondary} onClick={p.onAdopt}>
              <CheckCircle2 size={16} aria-hidden="true" /> Use rescan as current results
            </button>
            <button type="button" className={btnSecondary} onClick={p.onClear}>
              <RotateCcw size={16} aria-hidden="true" /> Rescan again
            </button>
          </div>
        </>
      )}
    </>
  );
}
