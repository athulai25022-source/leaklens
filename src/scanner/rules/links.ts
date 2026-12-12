import { lineAt, literalAtOrAfter } from '../lex';
import type { ScanContext } from '../types';
import { matchAll, perScan } from './util';

/**
 * Cross-file links: where frontend code calls an API route, and where code queries a database
 * table or Firestore collection. Used to attach "related locations" to backend findings.
 */
export interface Link {
  file: string;
  line: number;
  note: string;
}

const MAX_LINKS = 6;

const segs = (p: string) =>
  p
    .replace(/^https?:\/\/[^/]+/, '')
    .split(/[?#]/)[0]
    .split('/')
    .filter(Boolean)
    .map((s) => (/^(?:\$\{.*\}|:\w+\??|\{[^}]*\}|\[[^\]]*\]|<[^>]*>|\*)$/.test(s) || /\$\{/.test(s) ? '*' : s.toLowerCase()));

interface Call {
  file: string;
  line: number;
  segs: string[];
  raw: string;
}

function apiCalls(ctx: ScanContext): Call[] {
  return perScan(ctx, 'apiCalls', () => {
    const out: Call[] = [];
    for (const f of ctx.files) {
      if (f.kind !== 'js') continue;
      for (const m of matchAll(/\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|(?:api|http|client|instance|\$http)\.(?:get|post|put|patch|delete)|useSWR(?:Mutation)?|useQuery|ky(?:\.(?:get|post|put|patch|delete))?|\$fetch|useFetch|ofetch)\s*\(/g, f.code)) {
        const lit = literalAtOrAfter(f, m.index + m[0].length);
        if (!lit) continue;
        const v = lit.value;
        if (!/^(?:\/|https?:\/\/[^/]+\/|\$\{[^}]*\}\/)/.test(v)) continue;
        const s = segs(v.replace(/^\$\{[^}]*\}/, ''));
        if (s.length) out.push({ file: f.path, line: lineAt(f, m.index), segs: s, raw: v.split(/[?#]/)[0] });
      }
    }
    return out;
  });
}

const segEq = (a: string, b: string) => a === b || a === '*' || b === '*';

/** Frontend/other calls whose URL ends with this route path (routers can be mounted under a prefix). */
export function callersOfRoute(ctx: ScanContext, routePath: string, exclude: string): Link[] {
  const r = segs(routePath);
  if (!r.length || r.every((s) => s === '*')) return [];
  const out: Link[] = [];
  for (const c of apiCalls(ctx)) {
    if (c.file === exclude || c.segs.length < r.length) continue;
    if (r.length < 2 && c.segs.length !== r.length) continue;
    const tail = c.segs.slice(c.segs.length - r.length);
    if (tail.every((s, i) => segEq(s, r[i]))) out.push({ file: c.file, line: c.line, note: `calls ${c.raw.replace(/\$\{[^}]*\}/g, ':param')}` });
    if (out.length >= MAX_LINKS) break;
  }
  return out;
}

interface DataUse {
  file: string;
  line: number;
  name: string;
  op: string;
}

function dataUses(ctx: ScanContext): DataUse[] {
  return perScan(ctx, 'dataUses', () => {
    const out: DataUse[] = [];
    for (const f of ctx.files) {
      if (f.kind !== 'js' && f.kind !== 'py') continue;
      for (const m of matchAll(/\.\s*(from|table)\s*\(\s*['"]([\w-]+)['"]\s*\)(?:\s*\.\s*(select|insert|update|upsert|delete))?/g, f.content)) {
        if (m[1] === 'from' && f.kind === 'js' && !/supabase|createClient|@supabase/.test(f.content)) continue;
        out.push({ file: f.path, line: lineAt(f, m.index), name: m[2].toLowerCase(), op: m[3] ?? 'query' });
      }
      for (const m of matchAll(/\b(?:collection|collectionGroup|doc)\s*\(\s*(?:\w+\s*,\s*)?['"]([\w-]+)['"]|\.collection\s*\(\s*['"]([\w-]+)['"]/g, f.content)) {
        out.push({ file: f.path, line: lineAt(f, m.index), name: (m[1] ?? m[2]).toLowerCase(), op: 'firestore' });
      }
    }
    return out;
  });
}

/** Code that queries a Supabase/Postgres table (supabase.from('x')). */
export function usersOfTable(ctx: ScanContext, table: string): Link[] {
  return dataUses(ctx)
    .filter((u) => u.op !== 'firestore' && u.name === table.toLowerCase())
    .slice(0, MAX_LINKS)
    .map((u) => ({ file: u.file, line: u.line, note: `${u.op === 'query' ? 'queries' : u.op + 's'} "${u.name}" through the client` }));
}

/** Code that reads/writes a Firestore collection; collection "*" means any. */
export function usersOfCollection(ctx: ScanContext, collection: string): Link[] {
  return dataUses(ctx)
    .filter((u) => u.op === 'firestore' && (collection === '*' || u.name === collection.toLowerCase()))
    .slice(0, MAX_LINKS)
    .map((u) => ({ file: u.file, line: u.line, note: `uses the "${u.name}" collection` }));
}
