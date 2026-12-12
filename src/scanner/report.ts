import { countBySeverity } from './engine';
import { SKIP_REASON_LABEL } from './files';
import { buildFixPrompt } from './prompt';
import { stackSummary } from './stack';
import { maskSecretsInText } from './secrets';
import type { Comparison, ScanResult, SkipReason } from './types';

export const DISCLAIMER =
  'LeakLens performs static pattern-based analysis in your browser. Results are possible issues, not confirmed vulnerabilities. ' +
  'Protections reported as "not found" may exist in files that were not scanned or in infrastructure (gateways, hosting). ' +
  'An empty result does not mean the application is secure.';

export const LIMITATIONS = [
  'Pattern and heuristic based; it does not build a full program model or follow data flow. Cross-file links (frontend calls to routes, client queries to tables, repeated secrets) are name-based.',
  'Deep analysis: JavaScript/TypeScript (incl. .vue/.svelte/.astro), Python, JSON, .env, YAML/TOML/INI, SQL migrations, Firebase rules and HTML templates. Also checked: dependency manifests and lock files, Dockerfiles, Compose, Kubernetes, Terraform, GitHub Actions, nginx, Android/iOS/Capacitor config. Go, Ruby, PHP, Java, Kotlin, Swift, C# and other source files are only checked for secrets, weak crypto, logging and a few mobile patterns.',
  'Framework coverage: Express/Fastify/Hono, Next.js, SvelteKit, Nuxt, Supabase Edge Functions, Firebase Functions, Flask, FastAPI and Django. Routes defined in other ways may be missed.',
  'Database security configured only in a dashboard (Supabase RLS policies, Firebase rules, API key restrictions) is not visible unless it is in the uploaded files.',
  'Protections applied outside the scanned files (parent routers, API gateways, hosting rules) cannot be seen.',
  'Some findings may be false positives; some real issues will not be detected (false negatives).',
  'Dependency advisories come from a small list bundled with LeakLens (no network access), so many advisories are not covered. Run npm audit / pip-audit as well. node_modules, build output and media are not analysed.',
  'Binary files (databases, keystores, images) are reported by file name only; their contents are never opened.',
  '"No longer detected" means the rule no longer matches, not that the issue is proven fixed.',
];

export function skippedSummary(scan: ScanResult): { reason: SkipReason; label: string; count: number }[] {
  const m = new Map<SkipReason, number>();
  for (const s of scan.skipped) m.set(s.reason, (m.get(s.reason) ?? 0) + 1);
  return [...m.entries()].map(([reason, count]) => ({ reason, label: SKIP_REASON_LABEL[reason], count })).sort((a, b) => b.count - a.count);
}

export function toJson(scan: ScanResult, comparison?: Comparison | null): string {
  const report = {
    tool: 'LeakLens',
    reportVersion: 1,
    generatedAt: new Date().toISOString(),
    disclaimer: DISCLAIMER,
    limitations: LIMITATIONS,
    scan: {
      id: scan.id,
      label: scan.label,
      project: scan.projectName,
      startedAt: scan.startedAt,
      finishedAt: scan.finishedAt,
      durationMs: scan.durationMs,
      rulesRun: scan.rulesRun,
      filesScanned: scan.scannedFiles.length,
      scannedFiles: scan.scannedFiles.map((f) => f.path),
      filesSkipped: scan.skipped.length,
      skippedByReason: skippedSummary(scan).map(({ label, count }) => ({ reason: label, count })),
      ruleErrors: scan.errors,
    },
    detectedStack: scan.stack,
    summary: { possibleIssues: scan.findings.length, bySeverity: countBySeverity(scan.findings) },
    findings: scan.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      file: f.file,
      line: f.line,
      detail: f.detail,
      snippet: f.snippet.map((l) => `${l.number}: ${l.text}`),
      relatedLocations: f.related.map((r) => ({ file: r.file, line: r.line, note: r.note, code: r.text })),
      why: f.why,
      attackScenario: f.attackScenario,
      fix: f.fix,
      references: f.references.map((r) => `${r.id}: ${r.label}`),
      fixPrompt: buildFixPrompt(f),
    })),
    comparison: comparison
      ? {
          counts: comparison.counts,
          entries: comparison.entries.map((e) => ({
            status: e.status,
            ruleId: e.finding.ruleId,
            title: e.finding.title,
            file: e.finding.file,
            line: e.current?.line ?? e.finding.line,
          })),
        }
      : undefined,
  };
  return maskSecretsInText(JSON.stringify(report, null, 2));
}

const STATUS_LABEL = {
  'no-longer-detected': 'No longer detected',
  'still-present': 'Still present',
  new: 'New',
  'file-not-rescanned': 'File not in rescan',
} as const;

export function toText(scan: ScanResult, comparison?: Comparison | null): string {
  const c = countBySeverity(scan.findings);
  const out: string[] = [];
  const hr = '='.repeat(72);
  out.push('LEAKLENS STATIC SCAN REPORT', hr);
  out.push(`Project:        ${scan.projectName}`);
  out.push(`Scan:           ${scan.label} (${scan.finishedAt})`);
  out.push(`Detected stack: ${stackSummary(scan.stack)}`);
  out.push(`Files scanned:  ${scan.scannedFiles.length}`);
  out.push(`Files skipped:  ${scan.skipped.length}`);
  for (const s of skippedSummary(scan)) out.push(`  - ${s.label}: ${s.count}`);
  out.push(`Rules run:      ${scan.rulesRun.map((r) => r.id).join(', ')}`);
  out.push('');
  out.push(`Possible issues: ${scan.findings.length}  (Critical ${c.critical} · High ${c.high} · Medium ${c.medium} · Low ${c.low})`);
  out.push('');
  out.push('IMPORTANT', ...wrap(DISCLAIMER), '');
  if (comparison) {
    out.push('RESCAN COMPARISON', hr);
    for (const k of Object.keys(STATUS_LABEL) as (keyof typeof STATUS_LABEL)[]) out.push(`${STATUS_LABEL[k]}: ${comparison.counts[k]}`);
    out.push('');
    for (const e of comparison.entries) out.push(`[${STATUS_LABEL[e.status]}] ${e.finding.title} (${e.finding.file}:${e.current?.line ?? e.finding.line})`);
    out.push('');
  }
  out.push('POSSIBLE ISSUES', hr);
  if (scan.findings.length === 0) out.push('No possible issues were detected in the scanned files by the current rules.');
  scan.findings.forEach((f, i) => {
    out.push('');
    out.push(`${i + 1}. [${f.severity.toUpperCase()}] ${f.title}`);
    out.push(`   Rule: ${f.ruleId} · Confidence: ${f.confidence}`);
    out.push(`   Location: ${f.file}:${f.line}`);
    out.push(`   Detected: ${f.detail}`);
    out.push('   Code:');
    for (const l of f.snippet) out.push(`   ${String(l.number).padStart(5)}${l.highlight ? ' >' : '  '} ${l.text}`);
    if (f.related.length) {
      out.push('   Related locations:');
      for (const r of f.related) out.push(`     - ${r.file}:${r.line}  ${r.note}${r.text ? `  |  ${r.text}` : ''}`);
    }
    out.push('   Why it is risky:');
    out.push(...wrap(f.why, '     '));
    out.push('   How it could be abused:');
    f.attackScenario.forEach((s, j) => out.push(`     ${j + 1}. ${s}`));
    out.push('   How to fix:');
    f.fix.forEach((s) => out.push(`     - ${s}`));
    out.push(`   References: ${f.references.map((r) => r.id).join(', ')}`);
  });
  out.push('', 'LIMITATIONS', hr, ...LIMITATIONS.map((l) => `- ${l}`));
  return maskSecretsInText(out.join('\n'));
}

function wrap(text: string, indent = ''): string[] {
  const words = text.split(' ');
  const lines: string[] = [];
  let cur = '';
  for (const w of words) {
    if ((cur + ' ' + w).length > 76 - indent.length) {
      lines.push(indent + cur.trim());
      cur = w;
    } else cur += ' ' + w;
  }
  if (cur.trim()) lines.push(indent + cur.trim());
  return lines;
}
