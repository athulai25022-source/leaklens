import { FileJson, FileText, Info } from 'lucide-react';
import { Card, Notice, PageTitle, btnPrimary, btnSecondary } from '../components/ui';
import { countBySeverity } from '../scanner/engine';
import { stackSummary } from '../scanner/stack';
import { DISCLAIMER, LIMITATIONS, skippedSummary } from '../scanner/report';
import { RULES } from '../scanner/rules';
import type { Comparison, ScanResult } from '../scanner/types';
import { formatTime } from './Overview';

const MAX_LIST = 200;

export function Reports({ scan, comparison, onExport }: { scan: ScanResult; comparison: Comparison | null; onExport: (f: 'txt' | 'json') => void }) {
  const counts = countBySeverity(scan.findings);
  const skipped = skippedSummary(scan);

  return (
    <>
      <PageTitle title="Reports" subtitle="Export the results and review exactly what was and was not scanned.">
        <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">{formatTime(scan.finishedAt)}</span>
      </PageTitle>

      <Card as="section" className="p-gutter-lg flex flex-col gap-gutter-md">
        <header>
          <h2 className="font-title text-title-md text-on-surface">Export report</h2>
          <p className="font-body text-body-sm text-on-surface-variant">
            {scan.findings.length} possible issue(s): Critical {counts.critical} · High {counts.high} · Medium {counts.medium} · Low {counts.low}
            {comparison && ' · includes the latest rescan comparison'}. Secrets are masked in both formats, and the JSON includes each fix prompt.
          </p>
        </header>
        <div className="flex flex-wrap gap-gutter-sm">
          <button type="button" className={btnPrimary} onClick={() => onExport('txt')}>
            <FileText size={16} aria-hidden="true" /> Download TXT
          </button>
          <button type="button" className={btnSecondary} onClick={() => onExport('json')}>
            <FileJson size={16} aria-hidden="true" /> Download JSON
          </button>
        </div>
        <p className="font-body text-body-sm text-on-surface-variant">
          <span className="font-label text-on-surface">Detected stack:</span> {stackSummary(scan.stack)}
        </p>
        <Notice icon={<Info size={16} />}>{DISCLAIMER}</Notice>
      </Card>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-md items-start">
        <Card className="overflow-hidden">
          <details>
            <summary className="px-gutter-lg py-gutter-md cursor-pointer font-title text-title-md text-on-surface flex justify-between gap-gutter-sm">
              <span>Scanned files</span>
              <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">{scan.scannedFiles.length}</span>
            </summary>
            <ul className="border-t border-outline-variant max-h-80 overflow-auto px-gutter-lg py-gutter-sm font-mono text-mono-sm text-on-surface-variant">
              {scan.scannedFiles.slice(0, MAX_LIST).map((f) => (
                <li key={f.path} className="flex justify-between gap-gutter-sm py-0.5">
                  <span className="break-all">{f.path}</span>
                  <span className="tabular-nums shrink-0">{f.lines} lines</span>
                </li>
              ))}
              {scan.scannedFiles.length > MAX_LIST && <li className="py-0.5">…and {scan.scannedFiles.length - MAX_LIST} more (all listed in the JSON export)</li>}
              {scan.scannedFiles.length === 0 && <li>No files were scanned.</li>}
            </ul>
          </details>
        </Card>

        <Card className="overflow-hidden">
          <details>
            <summary className="px-gutter-lg py-gutter-md cursor-pointer font-title text-title-md text-on-surface flex justify-between gap-gutter-sm">
              <span>Skipped files</span>
              <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">{scan.skipped.length}</span>
            </summary>
            <div className="border-t border-outline-variant px-gutter-lg py-gutter-sm flex flex-col gap-gutter-sm max-h-80 overflow-auto">
              {skipped.length === 0 && <p className="font-body text-body-sm text-on-surface-variant">No files were skipped.</p>}
              {skipped.map((s) => (
                <div key={s.reason}>
                  <h3 className="font-label text-label-lg text-on-surface">
                    {s.label} <span className="font-mono text-mono-sm text-on-surface-variant">({s.count})</span>
                  </h3>
                  <ul className="font-mono text-mono-sm text-on-surface-variant">
                    {scan.skipped
                      .filter((x) => x.reason === s.reason)
                      .slice(0, 8)
                      .map((x) => (
                        <li key={x.path} className="break-all">{x.path}</li>
                      ))}
                    {s.count > 8 && <li>…and {s.count - 8} more</li>}
                  </ul>
                </div>
              ))}
            </div>
          </details>
        </Card>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-md items-start">
        <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
          <h2 className="font-title text-title-md text-on-surface">Rules run</h2>
          <ul className="flex flex-col gap-gutter-sm">
            {RULES.map((r) => (
              <li key={r.id} className="flex flex-col">
                <span className="font-label text-label-lg text-on-surface">
                  <span className="font-mono text-mono-sm text-on-surface-variant mr-gutter-sm">{r.id}</span>
                  {r.name}
                </span>
                <span className="font-body text-body-sm text-on-surface-variant">{r.summary}</span>
              </li>
            ))}
          </ul>
          {scan.errors.length > 0 && (
            <div className="border-t border-outline-variant pt-gutter-sm">
              <h3 className="font-label text-label-lg text-on-surface">Rule errors ({scan.errors.length})</h3>
              <ul className="font-mono text-mono-sm text-on-surface-variant">
                {scan.errors.slice(0, 20).map((e, i) => (
                  <li key={i} className="break-all">{e.ruleId} · {e.path}: {e.message}</li>
                ))}
              </ul>
            </div>
          )}
        </Card>
        <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
          <h2 className="font-title text-title-md text-on-surface">Limitations</h2>
          <ul className="flex flex-col gap-gutter-sm font-body text-body-sm text-on-surface-variant list-disc pl-gutter-md">
            {LIMITATIONS.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        </Card>
      </section>
    </>
  );
}
