import type { ReactNode } from 'react';
import type { Confidence, Severity } from '../scanner/types';

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ');

const SEV: Record<Severity, string> = {
  critical: 'bg-critical-container text-on-critical-container border-critical/30',
  high: 'bg-high-container text-on-high-container border-high/30',
  medium: 'bg-medium-container text-on-medium-container border-medium/30',
  low: 'bg-low-container text-on-low-container border-low/30',
};
export const SEV_DOT: Record<Severity, string> = { critical: 'bg-critical', high: 'bg-high', medium: 'bg-medium', low: 'bg-low' };
export const SEV_TEXT: Record<Severity, string> = {
  critical: 'text-on-critical-container',
  high: 'text-on-high-container',
  medium: 'text-on-medium-container',
  low: 'text-on-low-container',
};

const badgeBase = 'inline-flex items-center px-gutter-sm py-gutter-xs rounded-xs border font-label text-label-sm uppercase whitespace-nowrap';

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={cx(badgeBase, SEV[severity])}>{severity}</span>;
}

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  return (
    <span className={cx(badgeBase, 'bg-surface-container-highest border-outline-variant text-on-surface')} title="How sure the rule is that this pattern is a real issue">
      Confidence: {confidence}
    </span>
  );
}

export function Tag({ children, tone = 'neutral' }: { children: ReactNode; tone?: 'neutral' | 'verified' | 'medium' | 'critical' | 'high' }) {
  const tones = {
    neutral: 'bg-surface-container border-outline-variant text-on-surface-variant',
    verified: 'bg-verified-container border-verified/30 text-on-verified-container',
    medium: SEV.medium,
    high: SEV.high,
    critical: SEV.critical,
  };
  return <span className={cx(badgeBase, tones[tone])}>{children}</span>;
}

export const btnPrimary =
  'shrink-0 inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed';
export const btnSecondary =
  'shrink-0 inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded-sm bg-surface-container border border-outline-variant text-on-surface font-label text-label-lg hover:bg-surface-container-high transition-colors duration-state-change whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed';

export function Card({ children, className, as: As = 'article' }: { children: ReactNode; className?: string; as?: 'article' | 'section' | 'div' }) {
  return <As className={cx('bg-surface-container border border-outline-variant rounded-md', className)}>{children}</As>;
}

export function PageTitle({ title, subtitle, children }: { title: string; subtitle: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-gutter-md border-b border-outline-variant pb-gutter-md">
      <div className="flex flex-col gap-gutter-xs">
        <h1 className="font-headline text-headline-lg text-on-surface">{title}</h1>
        <p className="font-body text-body-md text-on-surface-variant">{subtitle}</p>
      </div>
      {children && <div className="flex flex-wrap items-center gap-gutter-sm">{children}</div>}
    </div>
  );
}

export function CodeBlock({ lines, label }: { lines: { number: number; text: string; highlight: boolean }[]; label?: string }) {
  return (
    <div className="bg-surface-container-lowest overflow-x-auto" role="region" aria-label={label ?? 'Code snippet'} tabIndex={0}>
      <div className="min-w-max py-gutter-sm font-mono text-mono-md">
        {lines.map((l) => (
          <div
            key={l.number}
            className={cx('flex gap-gutter-md px-gutter-md', l.highlight ? 'bg-high-container/60 border-l-2 border-high' : 'border-l-2 border-transparent')}
          >
            <span className="w-8 shrink-0 text-right text-on-surface-variant select-none tabular-nums">{l.number}</span>
            <span className={cx('whitespace-pre', l.highlight ? 'text-on-surface' : 'text-on-surface-variant')}>{l.text || ' '}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function Notice({ icon, children, tone = 'neutral' }: { icon: ReactNode; children: ReactNode; tone?: 'neutral' | 'error' | 'verified' }) {
  const tones = {
    neutral: 'bg-surface-container-low border-outline-variant text-on-surface-variant',
    error: 'bg-error-container border-error/30 text-on-error-container',
    verified: 'bg-verified-container border-verified/30 text-on-verified-container',
  };
  return (
    <div className={cx('flex items-start gap-gutter-sm px-gutter-md py-gutter-sm rounded-sm border font-body text-body-sm', tones[tone])}>
      <span className="shrink-0 mt-0.5" aria-hidden="true">{icon}</span>
      <div className="min-w-0">{children}</div>
    </div>
  );
}
