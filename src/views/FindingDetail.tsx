import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeft, Check, Code2, Copy, Download, FileWarning, Info, KeyRound, Link2, Terminal } from 'lucide-react';
import { Card, CodeBlock, ConfidenceBadge, Notice, SeverityBadge, Tag, btnPrimary, btnSecondary } from '../components/ui';
import { buildFixPrompt } from '../scanner/prompt';
import type { Finding } from '../scanner/types';
import { copyText, download } from '../upload';

export function FindingDetail({ finding, onBack, onVerify }: { finding: Finding; onBack: () => void; onVerify: () => void }) {
  const prompt = useMemo(() => buildFixPrompt(finding), [finding]);
  const [copied, setCopied] = useState<'ok' | 'fail' | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
    setCopied(null);
  }, [finding.id]);

  const copy = async () => {
    const ok = await copyText(prompt);
    setCopied(ok ? 'ok' : 'fail');
    setTimeout(() => setCopied(null), 2500);
  };

  const first = finding.snippet[0]?.number;
  const last = finding.snippet[finding.snippet.length - 1]?.number;

  return (
    <>
      <div>
        <button type="button" onClick={onBack} className="inline-flex items-center gap-gutter-xs font-label text-label-lg text-on-surface-variant hover:text-on-surface transition-colors duration-state-change">
          <ArrowLeft size={16} aria-hidden="true" /> Back to findings
        </button>
      </div>

      <Card as="section" className="p-gutter-lg flex flex-col lg:flex-row lg:items-center justify-between gap-gutter-md">
        <div className="flex flex-col gap-gutter-sm min-w-0">
          <div className="flex flex-wrap items-center gap-gutter-sm">
            <SeverityBadge severity={finding.severity} />
            <ConfidenceBadge confidence={finding.confidence} />
            <Tag tone="medium">Possible issue · needs review</Tag>
            <span className="font-mono text-mono-sm text-on-surface-variant">Rule: {finding.ruleId}</span>
          </div>
          <h1 ref={headingRef} tabIndex={-1} className="font-headline text-headline-lg text-on-surface outline-none">
            {finding.title}
          </h1>
          <div className="flex flex-wrap items-center gap-gutter-md font-mono text-mono-sm text-on-surface-variant">
            <span className="flex items-center gap-gutter-xs break-all">
              <Code2 size={14} aria-hidden="true" /> Location: {finding.file}:{finding.line}
            </span>
            <span>{finding.ruleName}</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-gutter-sm shrink-0">
          <button type="button" onClick={copy} className={btnPrimary}>
            {copied === 'ok' ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
            {copied === 'ok' ? 'Copied' : 'Copy Fix Prompt'}
          </button>
        </div>
      </Card>
      <span className="sr-only" aria-live="polite">
        {copied === 'ok' ? 'Fix prompt copied to clipboard' : copied === 'fail' ? 'Copy failed. Select the prompt text and copy it manually.' : ''}
      </span>

      {finding.isSecret && (
        <Notice icon={<KeyRound size={16} />} tone="error">
          <strong className="font-label">If this is a real key, treat it as exposed.</strong> Revoke or rotate it with the provider and replace it. Removing it from the code is not enough. The value is masked everywhere in LeakLens, including exports and prompts.
        </Notice>
      )}

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-md">
        <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
          <h2 className="font-title text-title-md text-on-surface">What was detected?</h2>
          <p className="font-body text-body-md text-on-surface-variant">{finding.detail}</p>
        </Card>
        <Card className="p-gutter-lg flex flex-col gap-gutter-sm">
          <h2 className="font-title text-title-md text-on-surface">Why is this risky?</h2>
          <p className="font-body text-body-md text-on-surface-variant">{finding.why}</p>
        </Card>
      </section>

      <Card as="section" className="overflow-hidden">
        <header className="px-gutter-lg py-gutter-sm border-b border-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm">
          <div className="flex items-center gap-gutter-sm min-w-0">
            <Code2 size={16} className="text-on-surface-variant" aria-hidden="true" />
            <h2 className="font-title text-title-md text-on-surface">Evidence</h2>
            <span className="font-mono text-mono-sm text-on-surface-variant truncate">
              {finding.snippet.length ? `${finding.file} (lines ${first}–${last})` : finding.file}
            </span>
          </div>
          <Tag>Secrets masked</Tag>
        </header>
        {finding.snippet.length ? (
          <CodeBlock lines={finding.snippet} label={`Code from ${finding.file}`} />
        ) : (
          <p className="px-gutter-lg py-gutter-md flex items-start gap-gutter-sm font-body text-body-sm text-on-surface-variant">
            <FileWarning size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
            Reported from the file name only. LeakLens does not open binary files such as databases, keystores or archives.
          </p>
        )}
      </Card>

      {finding.related.length > 0 && (
        <Card as="section" className="overflow-hidden">
          <header className="px-gutter-lg py-gutter-sm border-b border-outline-variant flex flex-wrap items-center gap-gutter-sm">
            <Link2 size={16} className="text-on-surface-variant" aria-hidden="true" />
            <h2 className="font-title text-title-md text-on-surface">Related locations</h2>
            <span className="font-body text-body-sm text-on-surface-variant">
              {finding.related.length} other place{finding.related.length === 1 ? '' : 's'} linked to this issue
            </span>
          </header>
          <ul className="divide-y divide-outline-variant">
            {finding.related.map((r, i) => (
              <li key={`${r.file}:${r.line}:${i}`} className="px-gutter-lg py-gutter-sm flex flex-col gap-gutter-xs min-w-0">
                <div className="flex flex-wrap items-baseline gap-x-gutter-sm gap-y-gutter-xs">
                  <span className="font-mono text-mono-sm text-on-surface break-all">
                    {r.file}:{r.line}
                  </span>
                  <span className="font-body text-body-sm text-on-surface-variant">{r.note}</span>
                </div>
                {r.text && <code className="font-mono text-mono-sm text-on-surface-variant bg-surface-container-low rounded-sm px-gutter-xs py-0.5 overflow-x-auto whitespace-pre block">{r.text}</code>}
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card as="section" className="p-gutter-lg flex flex-col gap-gutter-md">
        <header>
          <h2 className="font-title text-title-md text-on-surface">Attack Scenario</h2>
          <p className="font-body text-body-sm text-on-surface-variant">How this could be abused if the issue is real. High-level only.</p>
        </header>
        <ol className="grid grid-cols-1 md:grid-cols-3 gap-gutter-md">
          {finding.attackScenario.map((s, i) => (
            <li key={i} className="bg-surface-container-low border border-outline-variant rounded-sm p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-on-surface-variant">Step {i + 1}</span>
              <p className="font-body text-body-sm text-on-surface">{s}</p>
            </li>
          ))}
        </ol>
      </Card>

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md">
        <Card className="lg:col-span-8 p-gutter-lg flex flex-col gap-gutter-sm">
          <h2 className="font-title text-title-md text-on-surface">Recommended Fix</h2>
          <ul className="flex flex-col gap-gutter-sm font-body text-body-md text-on-surface-variant list-disc pl-gutter-md">
            {finding.fix.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
          <p className="font-body text-body-sm text-on-surface-variant border-t border-outline-variant pt-gutter-sm">
            <span className="text-on-surface font-label">Expected secure behaviour: </span>
            {finding.secureBehaviour}
          </p>
        </Card>
        <Card className="lg:col-span-4 p-gutter-lg flex flex-col gap-gutter-sm">
          <h2 className="font-title text-title-md text-on-surface">References</h2>
          <ul className="flex flex-col gap-gutter-xs">
            {finding.references.map((r) => (
              <li key={r.id} className="flex flex-col bg-surface-container-low border border-outline-variant rounded-sm px-gutter-sm py-gutter-xs">
                <span className="font-mono text-mono-sm text-on-surface">{r.id}</span>
                <span className="font-body text-body-sm text-on-surface-variant">{r.label}</span>
              </li>
            ))}
          </ul>
        </Card>
      </section>

      <Card as="section" className="overflow-hidden flex flex-col">
        <header className="px-gutter-lg py-gutter-sm border-b border-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm">
          <div className="flex items-center gap-gutter-sm">
            <Terminal size={16} className="text-primary" aria-hidden="true" />
            <h2 className="font-title text-title-md text-on-surface">Fix Prompt for your AI agent</h2>
          </div>
          <div className="flex flex-wrap gap-gutter-sm">
            <button type="button" onClick={copy} className={btnPrimary}>
              {copied === 'ok' ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
              {copied === 'ok' ? 'Copied' : 'Copy Fix Prompt'}
            </button>
            <button
              type="button"
              className={btnSecondary}
              onClick={() => download(`leaklens-fix-${finding.ruleId}-${finding.file.replace(/[^\w.-]+/g, '_')}-L${finding.line}.md`, prompt, 'text/markdown')}
            >
              <Download size={16} aria-hidden="true" /> Download
            </button>
          </div>
        </header>
        <pre
          tabIndex={0}
          aria-label="Fix prompt text"
          className="bg-surface-container-lowest p-gutter-lg font-mono text-mono-md text-on-surface-variant whitespace-pre-wrap break-words max-h-[480px] overflow-auto"
        >
          {prompt}
        </pre>
        <footer className="px-gutter-lg py-gutter-sm border-t border-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm">
          <span className="flex items-center gap-gutter-xs font-body text-body-sm text-on-surface-variant">
            <Info size={14} aria-hidden="true" /> Paste into your coding agent, apply the change, then upload the updated code in Fix Verification.
          </span>
          <button type="button" onClick={onVerify} className="font-label text-label-lg text-primary hover:underline">
            Continue to Fix Verification →
          </button>
        </footer>
      </Card>
    </>
  );
}
