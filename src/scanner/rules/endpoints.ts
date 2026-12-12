import { callArgs, lineAt } from '../lex';
import type { AnalyzedFile } from '../types';
import { findRoutes, matchAll, nextApiPath, nextHandlers } from './util';

/**
 * One HTTP entry point, in any supported framework.
 * `guards` = middleware / decorators / dependencies text; `body` = handler code (may include guards).
 */
export interface Endpoint {
  framework: string;
  method: string; // lower-case, or 'any'
  path: string;
  line: number;
  guards: string;
  body: string;
}

/** Path normalised for keyword matching: snake_case and CamelCase become path segments. */
export const matchPath = (p: string) =>
  ('/' + p.replace(/([a-z0-9])([A-Z])/g, '$1/$2').replace(/[_]/g, '/')).toLowerCase().replace(/\/+/g, '/');

const cache = new WeakMap<AnalyzedFile, Endpoint[]>();

export function endpointsOf(file: AnalyzedFile): Endpoint[] {
  let eps = cache.get(file);
  if (!eps) {
    eps = file.kind === 'js' ? jsEndpoints(file) : file.kind === 'py' ? pyEndpoints(file) : [];
    cache.set(file, eps);
  }
  return eps;
}

function jsEndpoints(file: AnalyzedFile): Endpoint[] {
  const out: Endpoint[] = [];
  // Express / Fastify / Hono / Koa-router: obj.method('/path', ...handlers)
  for (const r of findRoutes(file)) {
    out.push({ framework: 'express', method: r.method, path: r.path, line: r.line, guards: r.rest, body: r.rest });
  }
  const p = file.path;
  // Next.js app/ and pages/ API routes
  const api = nextApiPath(p);
  if (api) for (const h of nextHandlers(file)) out.push({ framework: 'next', method: h.method, path: '/api/' + api, line: h.line, guards: '', body: file.code });

  // SvelteKit +server.ts
  const sk = /(?:^|\/)src\/routes\/(.*?)\/?\+server\.[jt]s$/.exec(p);
  if (sk) {
    for (const m of matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*[:=]/g, file.code)) {
      out.push({ framework: 'sveltekit', method: (m[1] || m[2]).toLowerCase(), path: '/' + sk[1], line: lineAt(file, m.index), guards: '', body: file.code });
    }
  }
  // Nuxt / Nitro server/api/foo.post.ts
  const nx = /(?:^|\/)server\/(?:api|routes)\/(.+?)(?:\.(get|post|put|patch|delete))?\.[jt]s$/.exec(p);
  if (nx) {
    const d = /defineEventHandler|eventHandler/.exec(file.code);
    out.push({ framework: 'nuxt', method: nx[2] ?? 'any', path: '/api/' + nx[1].replace(/\/index$/, ''), line: d ? lineAt(file, d.index) : 1, guards: '', body: file.code });
  }
  // Supabase Edge Functions
  const sb = /(?:^|\/)supabase\/functions\/([^/]+)\/index\.[jt]s$/.exec(p);
  if (sb && !sb[1].startsWith('_')) {
    const d = /\b(?:Deno\.)?serve\s*\(/.exec(file.code);
    out.push({ framework: 'supabase-edge', method: 'any', path: '/functions/v1/' + sb[1], line: d ? lineAt(file, d.index) : 1, guards: '', body: file.code });
  }
  // Firebase Cloud Functions
  for (const m of matchAll(/(?:exports\.(\w+)|export\s+const\s+(\w+))\s*=\s*(?:functions\s*\.\s*(?:region\([^)]*\)\s*\.\s*)?https\s*\.\s*)?(onRequest|onCall)\s*\(/g, file.code)) {
    const args = callArgs(file, m.index + m[0].length - 1) ?? '';
    out.push({ framework: 'firebase', method: 'any', path: '/' + (m[1] || m[2]), line: lineAt(file, m.index), guards: m[3] === 'onCall' ? 'onCall' : '', body: args });
  }
  return out;
}

const PY_ROUTE_DECORATOR = /@([\w.]+)\.(route|get|post|put|patch|delete|api_route)\s*\(\s*(?:(?:path|rule)\s*=\s*)?[rbuf]*(["'])(.*?)\3([\s\S]*)/;

function indentOf(line: string) {
  return line.length - line.trimStart().length;
}

/** Lines of the indented block that follows line index `i`. */
function blockAfter(lines: string[], i: number): string {
  const base = indentOf(lines[i]);
  let j = i + 1;
  // skip the rest of a multi-line signature
  while (j < lines.length && !/:\s*$/.test(lines[j - 1]) && j - i < 15) j++;
  const out: string[] = [];
  for (; j < lines.length; j++) {
    const l = lines[j];
    if (l.trim() === '') {
      out.push(l);
      continue;
    }
    if (indentOf(l) <= base) break;
    out.push(l);
  }
  return out.join('\n');
}

function pyEndpoints(file: AnalyzedFile): Endpoint[] {
  const out: Endpoint[] = [];
  const lines = file.code.split('\n');
  const isDjangoViews = /(?:^|\/)views?(?:\.py$|\/)|(?:^|\/)api\.py$/.test(file.path) || /from\s+django|from\s+rest_framework/.test(file.code);
  let decorators: { text: string; line: number }[] = [];
  let open = 0; // paren depth inside a multi-line decorator
  // APIRouter(prefix="/admin") / Blueprint("x", __name__, url_prefix="/admin")
  const prefixes = new Map<string, string>();
  for (const m of matchAll(/^(\w+)\s*=\s*(?:\w+\.)?(?:APIRouter|Blueprint)\s*\(([^)]*)\)/gm, file.code)) {
    const pre = /(?:url_)?prefix\s*=\s*["']([^"']*)["']/.exec(m[2]);
    if (pre) prefixes.set(m[1], pre[1].replace(/\/$/, ''));
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const t = line.trim();
    if (open > 0) {
      decorators[decorators.length - 1].text += '\n' + line;
      open += (line.match(/\(/g) ?? []).length - (line.match(/\)/g) ?? []).length;
      continue;
    }
    if (t.startsWith('@')) {
      decorators.push({ text: line, line: i + 1 });
      open = Math.max(0, (line.match(/\(/g) ?? []).length - (line.match(/\)/g) ?? []).length);
      continue;
    }
    const def = /^(\s*)(?:async\s+)?def\s+(\w+)\s*\(([^)]*)/.exec(line);
    if (def) {
      const signature = lines.slice(i, i + 8).join('\n').split(/\)\s*(?:->[^:]*)?:/)[0];
      const guards = decorators.map((d) => d.text).join('\n') + '\n' + signature;
      const body = blockAfter(lines, i);
      let routed = false;
      for (const d of decorators) {
        const m = PY_ROUTE_DECORATOR.exec(d.text);
        if (!m) continue;
        routed = true;
        let methods = [m[2] === 'route' || m[2] === 'api_route' ? 'get' : m[2]];
        const mm = /methods\s*=\s*[[(]([^\])]*)/.exec(m[5]);
        if (mm) methods = [...mm[1].matchAll(/["'](\w+)["']/g)].map((x) => x[1].toLowerCase());
        const obj = m[1].split('.').pop() ?? m[1];
        const full = (prefixes.get(obj) ?? '') + (m[4] || '/');
        for (const method of methods) out.push({ framework: m[2] === 'route' ? 'flask' : 'fastapi', method, path: full, line: d.line, guards, body });
      }
      // Django function-based view
      if (!routed && isDjangoViews && def[1] === '' && /^\s*request\b/.test(def[3])) {
        const params = def[3].split(',').slice(1).map((x) => x.trim().split(/[:=\s]/)[0]).filter((x) => x && !x.startsWith('*'));
        out.push({ framework: 'django', method: 'any', path: [def[2], ...params.map((x) => `<${x}>`)].join('/'), line: i + 1, guards, body });
      }
      decorators = [];
      continue;
    }
    // Django class-based / DRF views
    const cls = /^class\s+(\w+)\s*\(([^)]*(?:View|ViewSet|Mixin)[^)]*)\)\s*:/.exec(line);
    if (cls) {
      const body = blockAfter(lines, i);
      out.push({ framework: 'django', method: 'any', path: cls[1].replace(/(?:View|ViewSet|APIView)$/, ''), line: i + 1, guards: decorators.map((d) => d.text).join('\n') + '\n' + line + '\n' + body, body });
      decorators = [];
      continue;
    }
    if (t !== '') decorators = [];
  }
  return out;
}
