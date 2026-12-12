import { callArgs, lineAt, literalAtOrAfter } from '../lex';
import type { AnalyzedFile, RuleHit } from '../types';

export function* matchAll(re: RegExp, text: string): Generator<RegExpExecArray> {
  const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  let m: RegExpExecArray | null;
  while ((m = g.exec(text))) {
    yield m;
    if (m[0].length === 0) g.lastIndex++;
  }
}

/** Identifiers that usually carry attacker-controlled input. */
export const USER_INPUT =
  /\b(?:req|request|ctx\.request|event)\s*\.\s*(?:body|query|params|headers|cookies)\b|\bsearchParams\b|\bformData\b|\blocation\.(?:search|hash|href)|\b(?:userInput|input|payload|args)\b|\brequest\s*\.\s*(?:args|form|json|values|data|files|GET|POST|query_params|path_params|get_json|cookies)\b|\b(?:Query|Form|Body)\s*\(/;

/** Literal is used with Python formatting: "..." % x  or  "...".format(x). */
export function isPyFormatted(file: AnalyzedFile, end: number): boolean {
  const after = file.code.slice(end, end + 60);
  return /^\s*%\s*[\w(\[{]/.test(after) || /^\s*\.\s*format\s*\(/.test(after);
}

/** Heuristic: code that ships to the browser. */
export function isClientFile(file: AnalyzedFile): boolean {
  if (file.kind !== 'js') return false;
  if (/^\s*['"]use client['"]/m.test(file.code)) return true;
  if (/\.(?:vue|svelte)$/.test(file.path)) return !/\+server\.|\+page\.server\./.test(file.path);
  if (/(?:^|\/)(?:api|server|functions|backend|supabase|scripts|lib\/server)\//.test(file.path)) return false;
  if (/(?:^|\/)route\.[jt]sx?$|\+server\.[jt]s$|\.server\.[jt]sx?$|middleware\.[jt]s$/.test(file.path)) return false;
  if (/import\.meta\.env\.VITE_|process\.env\.(?:NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_)/.test(file.code) && !/\bexpress\b|\breq\s*,\s*res\b/.test(file.code)) return true;
  return /\.[jt]sx$/.test(file.path) && /(?:^|\/)(?:components|pages|app|views|hooks|src)\//.test(file.path);
}

export interface Route {
  object: string;
  method: string;
  path: string;
  /** offset of the method call (start of `object`) */
  offset: number;
  line: number;
  /** argument text after the path literal: middleware + handler */
  rest: string;
}

const ROUTE_CALL =
  /\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|del|all|options)\s*\(/g;

/** Express/Fastify/Hono/Koa-router style routes: obj.method('/path', ...handlers) */
export function findRoutes(file: AnalyzedFile): Route[] {
  const routes: Route[] = [];
  for (const m of matchAll(ROUTE_CALL, file.code)) {
    const open = m.index + m[0].length - 1;
    const lit = literalAtOrAfter(file, open + 1);
    if (!lit || lit.interpolated || !lit.value.startsWith('/')) continue;
    const args = callArgs(file, open);
    if (args === null) continue;
    const restStart = lit.end - (open + 1);
    routes.push({
      object: m[1],
      method: m[2].toLowerCase(),
      path: lit.value,
      offset: m.index,
      line: lineAt(file, m.index),
      rest: args.slice(restStart),
    });
  }
  return routes;
}

/** Next.js API route: returns the API sub-path (e.g. "admin/users") or null. */
export function nextApiPath(path: string): string | null {
  const m = /(?:^|\/)(?:src\/)?(?:pages|app)\/api\/(.+?)(?:\/route|\/index)?\.(?:[cm]?[jt]sx?)$/.exec(path);
  return m ? m[1] : null;
}

/** Exported HTTP handlers in a Next.js route file. */
export function nextHandlers(file: AnalyzedFile): { method: string; line: number }[] {
  const out: { method: string; line: number }[] = [];
  for (const m of matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=/g, file.code)) {
    out.push({ method: (m[1] || m[2]).toLowerCase(), line: lineAt(file, m.index) });
  }
  if (out.length === 0) {
    const d = /export\s+default\s+(?:async\s+)?function|export\s+default\s+\w+/.exec(file.code);
    if (d && /\/pages\/api\/|^pages\/api\//.test(file.path)) out.push({ method: 'any', line: lineAt(file, d.index) });
  }
  return out;
}

export function hit(
  file: AnalyzedFile,
  offset: number,
  h: Omit<RuleHit, 'line'>,
): RuleHit {
  return { ...h, line: lineAt(file, offset) };
}

/** Is the literal at `start..end` joined to something with `+`? */
export function isConcatenated(file: AnalyzedFile, start: number, end: number): boolean {
  const after = file.code.slice(end, end + 200);
  const before = file.code.slice(Math.max(0, start - 200), start);
  return /^\s*\+(?!\+)/.test(after) || /(?<!\+)\+\s*$/.test(before) || /^\s*\.concat\s*\(/.test(after);
}

/** First argument of a call is a constant string (no interpolation, not concatenated). */
export function firstArgIsConstant(file: AnalyzedFile, openParen: number): boolean {
  const lit = literalAtOrAfter(file, openParen + 1);
  if (!lit || lit.interpolated) return false;
  const after = file.code.slice(lit.end, lit.end + 100);
  return /^\s*[,)]/.test(after);
}

export function dedupe(hits: RuleHit[]): RuleHit[] {
  const seen = new Set<string>();
  return hits.filter((h) => {
    const k = `${h.kind}:${h.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

const memo = new WeakMap<object, Map<string, unknown>>();
/** Compute a project-wide value once per scan (avoids O(n²) "found elsewhere" checks). */
export function perScan<T>(ctx: object, key: string, fn: () => T): T {
  let m = memo.get(ctx);
  if (!m) memo.set(ctx, (m = new Map()));
  if (!m.has(key)) m.set(key, fn());
  return m.get(key) as T;
}

/** Non-reversible short hash (FNV-1a) for grouping equal values without storing them. */
export function shortHash(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(36);
}
