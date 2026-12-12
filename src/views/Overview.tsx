import { AlertTriangle, CheckCircle2, FileJson, FileText, Info, Layers, ShieldOff, X } from 'lucide-react';
import { FindingRow } from '../components/FindingRow';
import { ScanProgress } from '../components/ScanProgress';
import { UploadZone } from '../components/UploadZone';
import { Card, Notice, PageTitle, SEV_DOT, SEV_TEXT, btnSecondary, cx } from '../components/ui';
import { countBySeverity } from '../scanner/engine';
import { LIMITATIONS, skippedSummary } from '../scanner/report';
import { RULES } from '../scanner/rules';
import type { Finding, ScanResult, Severity, StackInfo } from '../scanner/types';
import type { Progress } from '../useScanner';

interface Props {
  scan: ScanResult | null;
  progress: Progress | null;
  error: string | null;
  showUpload: boolean;
  onCancelUpload: () => void;
  onDismissError: () => void;
  onFiles: (f: FileList) => void;
  onDrop: (dt: DataTransfer) => void;
  onOpen: (f: Finding) => void;
  onViewAll: () => void;
  onExport: (format: 'txt' | 'json') => void;
  onReports: () => void;
}

const SEV_CARDS: { severity: Severity; hint: string }[] = [
  { severity: 'critical', hint: 'Review first' },
  { severity: 'high', hint: 'Review soon' },
  { severity: 'medium', hint: 'Worth checking' },
  { severity: 'low', hint: 'Informational' },
];

export function formatTime(iso: string) {
  return new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function Overview(p: Props) {
  const error = p.error && (
    <Notice icon={<AlertTriangle size={16} />} tone="error">
      <div className="flex items-start justify-between gap-gutter-sm">
        <span role="alert">{p.error}</span>
        <button type="button" onClick={p.onDismissError} aria-label="Dismiss error" className="shrink-0 hover:text-on-surface">
          <X size={16} aria-hidden="true" />
        </button>
      </div>
    </Notice>
  );

  if (p.progress) {
    return (
      <>
        <PageTitle title="Security Overview" subtitle="Scanning your code locally…" />
        <ScanProgress progress={p.progress} title="Scan in progress" />
      </>
    );
  }

  if (!p.scan || p.showUpload) {
    return (
      <>
        <PageTitle title={p.scan ? 'New Scan' : 'Scan your code'} subtitle="Find likely security weaknesses in code written with AI agents, and get fix prompts for your agent.">
          {p.scan && (
            <button type="button" className={btnSecondary} onClick={p.onCancelUpload}>
              Back to current results
            </button>
          )}
        </PageTitle>
        {error}
        <UploadZone
          title={p.scan ? 'Upload code to start a new scan' : 'Upload your project to start'}
          description={
            p.scan
              ? 'This replaces the current results. To check fixes against the current scan, use Fix Verification instead.'
              : 'Choose your project folder or individual files. Dependency folders (node_modules), build output and binaries are skipped automatically.'
          }
          onFiles={p.onFiles}
          onDrop={p.onDrop}
        />
        <section className="grid grid-cols-1 lg:grid-cols-3 gap-gutter-md">
          <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
            <h2 className="font-title text-title-md text-on-surface">Stays on your device</h2>
            <p className="font-body text-body-sm text-on-surface-variant">
              Files are read inside this browser tab. Nothing is uploaded to a server, no AI service is called, and your code is never executed. Static analysis only.
            </p>
          </Card>
          <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
            <h2 className="font-title text-title-md text-on-surface">What gets scanned</h2>
            <p className="font-body text-body-sm text-on-surface-variant">
              JavaScript / TypeScript (incl. Vue, Svelte, Astro) and Python source; .env, JSON, YAML/TOML, HTML templates, SQL migrations and Firebase rules; dependency manifests and lock files; Docker, Kubernetes, Terraform, GitHub Actions and nginx config; Android/iOS/Capacitor config; and other source files for secrets. Dependency folders, build output, media, minified bundles and type declarations are skipped.
            </p>
          </Card>
          <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
            <h2 className="font-title text-title-md text-on-surface">What it looks for</h2>
            <ul className="font-body text-body-sm text-on-surface-variant flex flex-col gap-0.5">
              {RULES.map((r) => (
                <li key={r.id} className="flex flex-col">
                  <span className="text-on-surface">{r.name}</span>
                  <span className="font-mono text-mono-sm text-on-surface-variant">{r.id}</span>
                </li>
              ))}
            </ul>
          </Card>
        </section>
      </>
    );
  }

  const scan = p.scan;
  const counts = countBySeverity(scan.findings);
  const top = scan.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').slice(0, 6);
  const skipped = skippedSummary(scan);

  return (
    <>
      <PageTitle title="Security Overview" subtitle="Possible issues found by static analysis of the uploaded files.">
        <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">Scanned: {formatTime(scan.finishedAt)}</span>
        <button type="button" className={btnSecondary} onClick={() => p.onExport('txt')}>
          <FileText size={16} aria-hidden="true" /> Export TXT
        </button>
        <button type="button" className={btnSecondary} onClick={() => p.onExport('json')}>
          <FileJson size={16} aria-hidden="true" /> Export JSON
        </button>
      </PageTitle>
      {error}

      {scan.scannedFiles.length === 0 && (
        <Notice icon={<ShieldOff size={16} />} tone="error">
          <strong className="font-label">No supported files were scanned.</strong> {scan.skipped.length} file(s) were skipped. Upload a folder containing JavaScript/TypeScript or Python source, or .env, JSON, YAML, SQL or template files.
        </Notice>
      )}

      <section className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md items-stretch">
        <Card className="xl:col-span-5 p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex items-center justify-between gap-gutter-sm">
            <h2 className="font-title text-title-md text-on-surface">Scan Coverage</h2>
            <button type="button" onClick={p.onReports} className="font-label text-label-lg text-primary hover:underline">
              Details
            </button>
          </header>
          <div className="flex items-baseline gap-gutter-sm flex-wrap">
            <span className="font-display text-display-lg-mobile sm:text-display-lg text-on-surface tabular-nums">{scan.scannedFiles.length}</span>
            <span className="font-body text-body-md text-on-surface-variant">files scanned</span>
            <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">· {scan.skipped.length} skipped · {scan.rulesRun.length} rules</span>
          </div>
          {skipped.length > 0 && (
            <ul className="flex flex-col gap-0.5 font-mono text-mono-sm text-on-surface-variant">
              {skipped.slice(0, 3).map((s) => (
                <li key={s.reason} className="flex justify-between gap-gutter-sm">
                  <span className="truncate">{s.label}</span>
                  <span className="tabular-nums">{s.count}</span>
                </li>
              ))}
            </ul>
          )}
          <p className="font-body text-body-sm text-on-surface-variant border-t border-outline-variant pt-gutter-sm">
            Results are possible issues, not proof. An empty result does not mean the application is secure.
          </p>
        </Card>

        <div className="xl:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-gutter-md items-stretch">
          {SEV_CARDS.map(({ severity, hint }) => (
            <Card key={severity} className="p-gutter-md flex flex-col justify-between gap-gutter-md h-full">
              <div className="flex items-center justify-between">
                <span className={cx('font-label text-label-sm uppercase', SEV_TEXT[severity])}>{severity}</span>
                <span className={cx('w-2.5 h-2.5 rounded-full', SEV_DOT[severity])} aria-hidden="true" />
              </div>
              <div className="flex flex-col gap-gutter-xs">
                <span className="font-display text-display-lg text-on-surface tabular-nums">{counts[severity]}</span>
                <span className="font-body text-body-sm text-on-surface-variant">{hint}</span>
              </div>
            </Card>
          ))}
        </div>
      </section>

      {scan.errors.length > 0 && (
        <Notice icon={<AlertTriangle size={16} />}>
          {scan.errors.length} rule check(s) failed on some files and were skipped for those files. See Reports for details.
        </Notice>
      )}

      {scan.scannedFiles.length > 0 && <StackCard stack={scan.stack} />}

      <section className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md items-stretch">
        <Card className="xl:col-span-7 p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex items-center justify-between gap-gutter-sm">
            <div>
              <h2 className="font-title text-title-md text-on-surface">Critical &amp; High Possible Issues</h2>
              <p className="font-body text-body-sm text-on-surface-variant">Ordered by severity, then confidence</p>
            </div>
            {scan.findings.length > 0 && (
              <button type="button" onClick={p.onViewAll} className="font-label text-label-lg text-primary hover:underline whitespace-nowrap">
                View all {scan.findings.length}
              </button>
            )}
          </header>
          {scan.scannedFiles.length === 0 ? (
            <p className="font-body text-body-sm text-on-surface-variant py-gutter-md">Nothing was checked because no supported files were scanned.</p>
          ) : scan.findings.length === 0 ? (
            <div className="flex flex-col items-center text-center gap-gutter-sm py-gutter-lg">
              <CheckCircle2 size={28} className="text-primary" aria-hidden="true" />
              <h3 className="font-title text-title-md text-on-surface">No possible issues detected</h3>
              <p className="font-body text-body-sm text-on-surface-variant max-w-md">
                None of the {scan.rulesRun.length} rules matched in the {scan.scannedFiles.length} scanned files. This does not mean the application is secure: these rules cover common patterns only, and code outside the scanned files was not checked.
              </p>
            </div>
          ) : top.length === 0 ? (
            <p className="font-body text-body-sm text-on-surface-variant py-gutter-md">
              No critical or high possible issues. {scan.findings.length > 0 && `${scan.findings.length} lower-severity possible issue(s) found.`}
            </p>
          ) : (
            <ul className="flex flex-col divide-y divide-outline-variant border border-outline-variant rounded-sm bg-surface-container-low">
              {top.map((f) => (
                <FindingRow key={f.id} finding={f} onOpen={p.onOpen} />
              ))}
            </ul>
          )}
        </Card>

        <Card className="xl:col-span-5 p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex items-center gap-gutter-sm">
            <Info size={16} className="text-on-surface-variant" aria-hidden="true" />
            <h2 className="font-title text-title-md text-on-surface">Limitations</h2>
          </header>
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

const STACK_ROWS: [Exclude<keyof StackInfo, 'languages'>, string][] = [
  ['frameworks', 'Frameworks'],
  ['databases', 'Data'],
  ['auth', 'Auth'],
  ['ai', 'AI'],
  ['payments', 'Payments'],
  ['hosting', 'Hosting & infra'],
  ['mobile', 'Mobile'],
  ['packageManagers', 'Package managers'],
];

function StackCard({ stack }: { stack: StackInfo }) {
  const rows = STACK_ROWS.filter(([k]) => stack[k].length > 0);
  return (
    <Card as="section" className="p-gutter-lg flex flex-col gap-gutter-md">
      <header className="flex flex-wrap items-center gap-gutter-sm">
        <Layers size={16} className="text-on-surface-variant" aria-hidden="true" />
        <h2 id="stack-heading" className="font-title text-title-md text-on-surface">
          Detected stack
        </h2>
        <span className="font-body text-body-sm text-on-surface-variant">From file names, dependency manifests and imports. Used to explain findings; it may be incomplete.</span>
      </header>
      {stack.languages.length === 0 && rows.length === 0 ? (
        <p className="font-body text-body-sm text-on-surface-variant">No framework or language could be identified from the scanned files.</p>
      ) : (
        <dl className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-x-gutter-lg gap-y-gutter-sm">
          {stack.languages.length > 0 && (
            <div className="flex flex-col gap-gutter-xs min-w-0">
              <dt className="font-label text-label-sm uppercase text-on-surface-variant">Languages</dt>
              <dd className="flex flex-wrap gap-gutter-xs">
                {stack.languages.slice(0, 6).map((l) => (
                  <span key={l.name} className="font-label text-label-sm bg-surface-container-low border border-outline-variant rounded-sm px-gutter-xs py-0.5 text-on-surface">
                    {l.name} <span className="text-on-surface-variant tabular-nums">· {l.files}</span>
                  </span>
                ))}
              </dd>
            </div>
          )}
          {rows.map(([k, label]) => (
            <div key={k} className="flex flex-col gap-gutter-xs min-w-0">
              <dt className="font-label text-label-sm uppercase text-on-surface-variant">{label}</dt>
              <dd className="flex flex-wrap gap-gutter-xs">
                {stack[k].map((v) => (
                  <span key={v} className="font-label text-label-sm bg-surface-container-low border border-outline-variant rounded-sm px-gutter-xs py-0.5 text-on-surface">
                    {v}
                  </span>
                ))}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </Card>
  );
}
