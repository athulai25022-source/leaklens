import { describe, expect, it, beforeAll } from 'vitest';
import { join } from 'node:path';
import { SAMPLE, scanDir } from './helpers';
import type { ScanResult } from '../src/scanner/types';

let vulnerable: ScanResult;
let safe: ScanResult;

beforeAll(async () => {
  vulnerable = await scanDir(join(SAMPLE, 'vulnerable'));
  safe = await scanDir(join(SAMPLE, 'safe'));
});

const of = (r: ScanResult, ruleId: string, file?: string) =>
  r.findings.filter((f) => f.ruleId === ruleId && (!file || f.file === file));

const cases: { rule: string; file: string; kinds: string[] }[] = [
  { rule: 'LL-SECRET-001', file: 'src/config.ts', kinds: ['known-format', 'generic-assignment'] },
  { rule: 'LL-SECRET-001', file: '.env', kinds: ['env-file'] },
  { rule: 'LL-RATE-002', file: 'src/routes/auth.ts', kinds: ['auth-no-limit'] },
  { rule: 'LL-SQLI-003', file: 'src/db/users.ts', kinds: ['sql-template', 'sql-concat'] },
  { rule: 'LL-EXEC-004', file: 'src/utils/convert.ts', kinds: ['shell-dynamic', 'eval', 'new-function'] },
  { rule: 'LL-XSS-005', file: 'src/components/Comment.tsx', kinds: ['react-dangerous-html', 'dom-html-sink'] },
  { rule: 'LL-CONFIG-006', file: 'src/server.ts', kinds: ['cors-open', 'cookie-insecure', 'debug-mode'] },
  { rule: 'LL-AUTHZ-007', file: 'src/routes/admin.ts', kinds: ['route-no-auth', 'idor'] },
  // Phase 1 rules
  { rule: 'LL-RATE-002', file: 'src/routes/ai.ts', kinds: ['ai-no-limit', 'upload-no-limit', 'upload-no-size-limit'] },
  { rule: 'LL-AUTH-008', file: 'src/auth/tokens.ts', kinds: ['jwt-weak-secret', 'jwt-no-verify', 'jwt-no-expiry', 'token-localstorage', 'insecure-random'] },
  { rule: 'LL-DATA-009', file: 'supabase/migrations/001_init.sql', kinds: ['rls-missing', 'rls-permissive'] },
  { rule: 'LL-DATA-009', file: 'firestore.rules', kinds: ['firebase-open'] },
  { rule: 'LL-INPUT-010', file: 'src/routes/proxy.ts', kinds: ['ssrf', 'path-traversal', 'open-redirect', 'mass-assignment'] },
  { rule: 'LL-XSS-005', file: 'templates/profile.html', kinds: ['template-unescaped'] },
  // Python (Flask / Django)
  { rule: 'LL-RATE-002', file: 'api/app.py', kinds: ['auth-no-limit'] },
  { rule: 'LL-SQLI-003', file: 'api/app.py', kinds: ['sql-python-format'] },
  { rule: 'LL-EXEC-004', file: 'api/app.py', kinds: ['shell-dynamic', 'unsafe-deserialize'] },
  { rule: 'LL-XSS-005', file: 'api/app.py', kinds: ['python-mark-safe'] },
  { rule: 'LL-CONFIG-006', file: 'api/app.py', kinds: ['cors-open', 'debug-mode'] },
  { rule: 'LL-CONFIG-006', file: 'api/settings.py', kinds: ['debug-mode', 'insecure-setting', 'cors-open'] },
  { rule: 'LL-AUTHZ-007', file: 'api/app.py', kinds: ['route-no-auth'] },
  { rule: 'LL-AUTH-008', file: 'api/app.py', kinds: ['jwt-no-verify'] },
  { rule: 'LL-AUTH-008', file: 'api/settings.py', kinds: ['jwt-weak-secret'] },
];

describe('each rule catches the vulnerable sample', () => {
  for (const c of cases) {
    it(`${c.rule} flags ${c.file} (${c.kinds.join(', ')})`, () => {
      const kinds = new Set(of(vulnerable, c.rule, c.file).map((f) => f.kind));
      for (const k of c.kinds) expect(kinds, `missing kind ${k}`).toContain(k);
    });
  }
});

describe('each rule ignores the safe sample', () => {
  const rules = [...new Set(cases.map((c) => c.rule))];
  for (const rule of rules) {
    it(`${rule} reports nothing in the safe project`, () => {
      expect(of(safe, rule).map((f) => `${f.file}:${f.line} ${f.kind}`)).toEqual([]);
    });
  }
  it('safe project has zero findings and no rule errors', () => {
    expect(safe.findings).toHaveLength(0);
    expect(safe.errors).toEqual([]);
  });
});

describe('finding locations', () => {
  it('points at the right lines', () => {
    const line = (rule: string, file: string, kind: string) => of(vulnerable, rule, file).find((f) => f.kind === kind)?.line;
    expect(line('LL-RATE-002', 'src/routes/auth.ts', 'auth-no-limit')).toBe(7);
    expect(line('LL-SQLI-003', 'src/db/users.ts', 'sql-template')).toBe(5);
    expect(line('LL-SQLI-003', 'src/db/users.ts', 'sql-concat')).toBe(9);
    expect(line('LL-EXEC-004', 'src/utils/convert.ts', 'eval')).toBe(11);
    expect(line('LL-AUTHZ-007', 'src/routes/admin.ts', 'route-no-auth')).toBe(7);
    expect(line('LL-SQLI-003', 'api/app.py', 'sql-python-format')).toBe(17);
    expect(line('LL-EXEC-004', 'api/app.py', 'shell-dynamic')).toBe(33);
    expect(line('LL-RATE-002', 'api/app.py', 'auth-no-limit')).toBe(13);
    expect(line('LL-AUTH-008', 'src/auth/tokens.ts', 'jwt-no-verify')).toBe(10);
    expect(line('LL-DATA-009', 'firestore.rules', 'firebase-open')).toBe(5);
  });
  it('snippets highlight the reported line', () => {
    for (const f of vulnerable.findings) {
      const hl = f.snippet.find((l) => l.highlight);
      expect(hl?.number).toBe(f.line);
    }
  });
});
