import { useMemo, useState } from 'react';
import { CheckCircle2, Search } from 'lucide-react';
import { FindingRow } from '../components/FindingRow';
import { Card, PageTitle, SEV_DOT, cx } from '../components/ui';
import { countBySeverity } from '../scanner/engine';
import { SEVERITY_ORDER, type Finding, type ScanResult, type Severity } from '../scanner/types';

export function Findings({ scan, onOpen }: { scan: ScanResult; onOpen: (f: Finding) => void }) {
  const [active, setActive] = useState<Set<Severity>>(new Set(SEVERITY_ORDER));
  const [rule, setRule] = useState('all');
  const [query, setQuery] = useState('');
  const counts = countBySeverity(scan.findings);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scan.findings.filter(
      (f) =>
        active.has(f.severity) &&
        (rule === 'all' || f.ruleId === rule) &&
        (!q || f.title.toLowerCase().includes(q) || f.file.toLowerCase().includes(q)),
    );
  }, [scan.findings, active, rule, query]);

  const toggle = (s: Severity) =>
    setActive((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });

  return (
    <>
      <PageTitle title="Findings" subtitle={`${scan.findings.length} possible issue(s) in ${scan.scannedFiles.length} scanned file(s). Select one to see details and its fix prompt.`} />

      {scan.findings.length === 0 ? (
        <Card className="p-gutter-xl flex flex-col items-center text-center gap-gutter-sm">
          <CheckCircle2 size={28} className="text-primary" aria-hidden="true" />
          <h2 className="font-title text-title-md text-on-surface">No possible issues detected</h2>
          <p className="font-body text-body-sm text-on-surface-variant max-w-md">
            The current rules found nothing in the scanned files. This is not proof that the application is secure.
          </p>
        </Card>
      ) : (
        <Card className="overflow-hidden" as="section">
          <div className="px-gutter-md py-gutter-sm border-b border-outline-variant flex flex-col lg:flex-row lg:items-center gap-gutter-sm justify-between">
            <div className="flex flex-wrap gap-gutter-xs" role="group" aria-label="Filter by severity">
              {SEVERITY_ORDER.map((s) => (
                <button
                  key={s}
                  type="button"
                  aria-pressed={active.has(s)}
                  onClick={() => toggle(s)}
                  className={cx(
                    'inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-xs border font-label text-label-sm uppercase transition-colors duration-state-change',
                    active.has(s) ? 'bg-surface-container-highest border-outline text-on-surface' : 'border-outline-variant text-on-surface-variant opacity-60',
                  )}
                >
                  <span className={cx('w-2 h-2 rounded-full', SEV_DOT[s])} aria-hidden="true" />
                  {s} <span className="font-mono tabular-nums">{counts[s]}</span>
                </button>
              ))}
            </div>
            <div className="flex flex-col sm:flex-row gap-gutter-sm">
              <label className="sr-only" htmlFor="rule-filter">Filter by rule</label>
              <select
                id="rule-filter"
                value={rule}
                onChange={(e) => setRule(e.target.value)}
                className="bg-surface-container-low border border-outline-variant rounded-sm px-gutter-sm py-gutter-xs font-label text-label-lg text-on-surface"
              >
                <option value="all">All rules</option>
                {scan.rulesRun.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {r.name}
                  </option>
                ))}
              </select>
              <div className="flex items-center gap-gutter-xs bg-surface-container-low border border-outline-variant rounded-sm px-gutter-sm">
                <Search size={14} className="text-on-surface-variant" aria-hidden="true" />
                <label className="sr-only" htmlFor="finding-search">Search findings</label>
                <input
                  id="finding-search"
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search title or file"
                  className="bg-transparent py-gutter-xs font-body text-body-sm text-on-surface placeholder:text-on-surface-variant outline-none w-full sm:w-48"
                />
              </div>
            </div>
          </div>
          {visible.length === 0 ? (
            <p className="px-gutter-md py-gutter-lg font-body text-body-sm text-on-surface-variant">No findings match these filters.</p>
          ) : (
            <ul className="flex flex-col divide-y divide-outline-variant bg-surface-container-low" aria-label="Possible issues">
              {visible.map((f) => (
                <FindingRow key={f.id} finding={f} onOpen={onOpen} />
              ))}
            </ul>
          )}
        </Card>
      )}
    </>
  );
}
