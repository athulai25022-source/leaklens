import { analyze } from './lex';
import { RULES } from './rules';
import { maskSecretsInText } from './secrets';
import { detectStack } from './stack';
import type { AnalyzedFile, Confidence, Finding, Rule, RuleHit, ScanContext, ScanResult, SkippedFile, SourceFile } from './types';
import { SEVERITY_ORDER } from './types';

export interface ScanProgress {
  phase: 'analyzing' | 'done';
  done: number;
  total: number;
  currentFile?: string;
}

export interface ScanOptions {
  label?: string;
  projectName?: string;
  skipped?: SkippedFile[];
  rules?: Rule[];
  onProgress?: (p: ScanProgress) => void;
}

const CONFIDENCE_ORDER: Confidence[] = ['high', 'medium', 'low'];
const MAX_SNIPPET_LINE = 240;

/**
 * Let the browser paint between chunks. MessageChannel is not throttled in background tabs
 * (setTimeout can be clamped to 1s there, which would stall large scans).
 */
const yieldToUi = (): Promise<void> =>
  typeof MessageChannel === 'undefined'
    ? new Promise((r) => setTimeout(r, 0))
    : new Promise((r) => {
        const ch = new MessageChannel();
        ch.port1.onmessage = () => {
          ch.port1.close();
          r();
        };
        ch.port2.postMessage(null);
      });

function normalizeLine(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

function snippetFor(file: AnalyzedFile, line: number) {
  const from = Math.max(1, line - 2);
  const to = Math.min(file.lines.length, line + 2);
  const out = [];
  for (let n = from; n <= to; n++) {
    let text = maskSecretsInText(file.lines[n - 1] ?? '');
    if (text.length > MAX_SNIPPET_LINE) text = text.slice(0, MAX_SNIPPET_LINE) + ' …';
    out.push({ number: n, text, highlight: n === line });
  }
  return out;
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      CONFIDENCE_ORDER.indexOf(a.confidence) - CONFIDENCE_ORDER.indexOf(b.confidence) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
}

/** Run all rules over the given files. Pure static analysis: file contents are never executed. */
export async function scan(sources: SourceFile[], opts: ScanOptions = {}): Promise<ScanResult> {
  const rules = opts.rules ?? RULES;
  const started = Date.now();
  const total = sources.length;
  const analyzed: AnalyzedFile[] = [];
  const errors: ScanResult['errors'] = [];

  // Pass 1: lex every file (rules need the whole project for "found elsewhere" checks).
  let lastYield = Date.now();
  for (let i = 0; i < sources.length; i++) {
    try {
      analyzed.push(analyze(sources[i]));
    } catch (e) {
      errors.push({ path: sources[i].path, ruleId: 'lexer', message: String(e) });
    }
    if (Date.now() - lastYield > 16) {
      opts.onProgress?.({ phase: 'analyzing', done: Math.floor(i / 2), total, currentFile: sources[i].path });
      await yieldToUi();
      lastYield = Date.now();
    }
  }

  // Pass 2: stack detection + rules.
  const allPaths = [...analyzed.map((f) => f.path), ...(opts.skipped ?? []).map((s) => s.path)];
  const ctx: ScanContext = { files: analyzed, allPaths, stack: detectStack(analyzed, allPaths) };
  const byPath = new Map(analyzed.map((f) => [f.path, f]));
  const raw: { finding: Finding; groupKey?: string }[] = [];
  const ids = new Set<string>();

  const lineText = (path: string, line: number): string | undefined => {
    const f = byPath.get(path);
    if (!f) return undefined;
    const t = maskSecretsInText(f.lines[line - 1] ?? '').trim();
    return t.length > MAX_SNIPPET_LINE ? t.slice(0, MAX_SNIPPET_LINE) + ' …' : t;
  };

  const emit = (rule: Rule, path: string, h: RuleHit) => {
    const content = rule.kinds[h.kind];
    if (!content) return;
    const id = `${rule.id}:${path}:${h.line}:${h.kind}`;
    if (ids.has(id)) return;
    ids.add(id);
    const file = byPath.get(path);
    const line = Math.max(1, h.line);
    raw.push({
      groupKey: h.groupKey,
      finding: {
        ...content,
        title: h.title ?? content.title,
        id,
        ruleId: rule.id,
        ruleName: rule.name,
        kind: h.kind,
        severity: h.severity,
        confidence: h.confidence,
        file: path,
        line,
        detail: maskSecretsInText(h.detail),
        snippet: file ? snippetFor(file, line) : [],
        fingerprint: `${rule.id}|${h.kind}|${path}|${file ? normalizeLine(maskSecretsInText(file.lines[line - 1] ?? '')) : 'path-only'}`,
        isSecret: rule.id === 'LL-SECRET-001',
        related: (h.related ?? [])
          .filter((r) => !(r.file === path && r.line === line))
          .map((r) => ({ file: r.file, line: Math.max(1, r.line), note: maskSecretsInText(r.note), text: lineText(r.file, r.line) })),
      },
    });
  };

  for (let i = 0; i < analyzed.length; i++) {
    const file = analyzed[i];
    opts.onProgress?.({ phase: 'analyzing', done: Math.floor(total / 2 + i / 2), total, currentFile: file.path });
    for (const rule of rules) {
      if (!rule.appliesTo.includes(file.kind)) continue;
      let hits;
      try {
        hits = rule.run(file, ctx);
      } catch (e) {
        errors.push({ path: file.path, ruleId: rule.id, message: e instanceof Error ? e.message : String(e) });
        continue;
      }
      for (const h of hits) emit(rule, file.path, h);
    }
    if (Date.now() - lastYield > 16) {
      await yieldToUi();
      lastYield = Date.now();
    }
  }

  // Pass 3: project-wide checks (path-only files, cross-file correlations).
  for (const rule of rules) {
    if (!rule.runProject) continue;
    try {
      for (const h of rule.runProject(ctx)) emit(rule, h.file, h);
    } catch (e) {
      errors.push({ path: '(project)', ruleId: rule.id, message: e instanceof Error ? e.message : String(e) });
    }
  }
  const findings = mergeGroups(raw);
  opts.onProgress?.({ phase: 'done', done: total, total });

  const finished = Date.now();
  return {
    id: `scan-${started.toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
    label: opts.label ?? 'Scan',
    projectName: opts.projectName ?? 'Uploaded files',
    startedAt: new Date(started).toISOString(),
    finishedAt: new Date(finished).toISOString(),
    durationMs: finished - started,
    scannedFiles: analyzed.map((f) => ({ path: f.path, kind: f.kind, lines: f.lines.length })),
    skipped: opts.skipped ?? [],
    findings: sortFindings(findings),
    stack: ctx.stack,
    rulesRun: rules.map((r) => ({ id: r.id, name: r.name })),
    errors,
  };
}

/**
 * Merge hits of the same rule that share a groupKey (kinds may differ) into one finding:
 * the most severe / confident one is the primary location, the others become related locations.
 */
export function mergeGroups(raw: { finding: Finding; groupKey?: string }[]): Finding[] {
  const out: Finding[] = [];
  const groups = new Map<string, Finding[]>();
  for (const { finding, groupKey } of raw) {
    if (!groupKey) {
      out.push(finding);
      continue;
    }
    const k = `${finding.ruleId}|${groupKey}`;
    const g = groups.get(k);
    if (g) g.push(finding);
    else groups.set(k, [finding]);
  }
  for (const g of groups.values()) {
    const [primary, ...rest] = sortFindings(g);
    if (rest.length === 0) {
      out.push(primary);
      continue;
    }
    const seen = new Set(primary.related.map((r) => `${r.file}:${r.line}`));
    const related = [...primary.related];
    for (const f of rest) {
      for (const r of [{ file: f.file, line: f.line, note: f.detail, text: f.snippet.find((l) => l.highlight)?.text }, ...f.related]) {
        const key = `${r.file}:${r.line}`;
        if (key === `${primary.file}:${primary.line}` || seen.has(key)) continue;
        seen.add(key);
        related.push(r);
      }
    }
    const files = new Set([primary.file, ...related.map((r) => r.file)]);
    out.push({
      ...primary,
      related,
      detail: `${primary.detail} Also found in ${related.length} other place${related.length === 1 ? '' : 's'}${files.size > 1 ? ` across ${files.size} files` : ''}; see Related locations.`,
    });
  }
  return out;
}

export function countBySeverity(findings: Finding[]) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}
