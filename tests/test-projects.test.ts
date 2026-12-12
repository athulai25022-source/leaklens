import { beforeAll, describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { compareScans, scanFolder } from './projectLoader';
import { buildFixPrompt } from '../src/scanner/prompt';
import { toJson, toText } from '../src/scanner/report';
import type { ScanResult } from '../src/scanner/types';

const root = join(__dirname, '..', 'test-projects');
const at = (r: ScanResult) => r.findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`);
const has = (r: ScanResult, rule: string, file: string, line?: number) =>
  r.findings.some((f) => f.ruleId === rule && f.file === file && (line === undefined || f.line === line));

describe('test-projects/shopfast-api (Express)', () => {
  let r: ScanResult;
  beforeAll(async () => (r = await scanFolder(join(root, 'shopfast-api'))));

  it('skips dependencies, build output, images and docs', () => {
    expect(Object.fromEntries(r.skipped.map((s) => [s.path, s.reason]))).toEqual({
      'assets/logo.png': 'media',
      'dist/bundle.js': 'excluded-folder',
      'docs/notes.md': 'unsupported-type',
      'node_modules/fake-orm/index.js': 'excluded-folder',
    });
  });

  it('finds every planted issue', () => {
    const expected: [string, string, number][] = [
      ['LL-SECRET-001', 'src/config/keys.ts', 3], // OpenAI
      ['LL-SECRET-001', 'src/config/keys.ts', 4], // GitHub
      ['LL-SECRET-001', 'src/config/keys.ts', 5], // SendGrid
      ['LL-SECRET-001', 'src/config/keys.ts', 6], // password
      ['LL-SECRET-001', 'src/config/keys.ts', 7], // Google
      ['LL-SECRET-001', 'src/config/keys.ts', 12], // admin password
      ['LL-SECRET-001', '.env', 4],
      ['LL-SECRET-001', '.env', 5],
      ['LL-SECRET-001', '.env', 6],
      ['LL-SECRET-001', 'config/default.json', 3],
      ['LL-RATE-002', 'src/routes/auth.ts', 8],
      ['LL-RATE-002', 'src/routes/auth.ts', 19],
      ['LL-SQLI-003', 'src/routes/admin.ts', 12],
      ['LL-SQLI-003', 'src/routes/orders.ts', 15],
      ['LL-SQLI-003', 'src/db/queries.ts', 4],
      ['LL-SQLI-003', 'src/db/queries.ts', 9],
      ['LL-EXEC-004', 'src/routes/files.ts', 8],
      ['LL-EXEC-004', 'src/routes/files.ts', 15],
      ['LL-EXEC-004', 'src/routes/files.ts', 21],
      ['LL-EXEC-004', 'src/utils/rules.ts', 2],
      ['LL-EXEC-004', 'src/utils/rules.ts', 6],
      ['LL-XSS-005', 'src/routes/users.ts', 9],
      ['LL-CONFIG-006', 'src/index.ts', 13],
      ['LL-CONFIG-006', 'src/index.ts', 25],
      ['LL-CONFIG-006', 'src/routes/auth.ts', 15],
      ['LL-CONFIG-006', 'src/db/pool.ts', 6],
      ['LL-CONFIG-006', '.env', 7],
      ['LL-CONFIG-006', '.env', 8],
      ['LL-AUTHZ-007', 'src/routes/admin.ts', 6],
      ['LL-AUTHZ-007', 'src/routes/admin.ts', 21],
    ];
    for (const [rule, file, line] of expected) expect(has(r, rule, file, line), `${rule} ${file}:${line}`).toBe(true);
  });

  it('does not flag safe code', () => {
    expect(r.findings.filter((f) => ['.env.example', 'src/middleware/auth.ts', 'src/services/password.ts'].includes(f.file))).toEqual([]);
    // orders.ts has requireAuth (no route-no-auth) but /orders/:id has no ownership check (possible IDOR)
    expect(r.findings.filter((f) => f.file === 'src/routes/orders.ts').map((f) => `${f.ruleId}:${f.kind}:${f.line}`).sort()).toEqual([
      'LL-AUTHZ-007:idor:8',
      'LL-SQLI-003:sql-concat:15',
    ]);
    expect(has(r, 'LL-AUTHZ-007', 'src/index.ts')).toBe(false); // /api/health is public
  });
});

describe('test-projects/nextjs-dashboard (Next.js)', () => {
  let r: ScanResult;
  beforeAll(async () => (r = await scanFolder(join(root, 'nextjs-dashboard'))));

  it('finds the planted issues and skips .next', () => {
    expect(r.skipped).toEqual([{ path: '.next/server/page.js', reason: 'excluded-folder' }]);
    for (const [rule, file] of [
      ['LL-SECRET-001', '.env.local'],
      ['LL-SECRET-001', 'lib/firebase.ts'],
      ['LL-RATE-002', 'app/api/login/route.ts'],
      ['LL-SQLI-003', 'app/api/reports/export/route.ts'],
      ['LL-AUTHZ-007', 'app/api/admin/users/route.ts'],
      ['LL-AUTHZ-007', 'pages/api/settings.ts'],
      ['LL-XSS-005', 'components/Markdown.tsx'],
      ['LL-CONFIG-006', 'pages/api/settings.ts'],
      ['LL-CONFIG-006', 'lib/auth.ts'],
    ]) expect(has(r, rule, file), `${rule} ${file}`).toBe(true);
    expect(has(r, 'LL-XSS-005', 'components/Comments.tsx', 11)).toBe(true); // insertAdjacentHTML
    expect(has(r, 'LL-XSS-005', 'components/Comments.tsx', 18)).toBe(true); // document.write
    expect(r.findings.find((f) => f.file === '.env.local' && f.line === 3)?.title).toMatch(/public/);
  });

  it('leaves safe routes and sanitized HTML alone', () => {
    expect(r.findings.filter((f) => f.file.startsWith('app/api/billing') || f.file.startsWith('app/api/health'))).toEqual([]);
    expect(has(r, 'LL-XSS-005', 'components/Comments.tsx', 9)).toBe(false); // DOMPurify
  });
});

describe('test-projects/edge-cases', () => {
  let r: ScanResult;
  beforeAll(async () => (r = await scanFolder(join(root, 'edge-cases'))));

  it('skips every file in should-skip/, coverage/ and vendor/ for the right reason', () => {
    const reasons = Object.fromEntries(r.skipped.map((s) => [s.path, s.reason]));
    expect(reasons).toMatchObject({
      'should-skip/empty.ts': 'empty',
      'should-skip/whitespace-only.ts': 'empty',
      'should-skip/huge-generated.ts': 'too-large',
      'should-skip/app.bundle.js': 'minified',
      'should-skip/jquery.min.js': 'minified',
      'should-skip/fake-binary.js': 'binary',
      'should-skip/types.d.ts': 'unsupported-type',
      'should-skip/config.xml': 'unsupported-type',
      'coverage/lcov-report.js': 'excluded-folder',
      'vendor/legacy.js': 'excluded-folder',
    });
    expect(r.findings.filter((f) => f.file.startsWith('should-skip/'))).toEqual([]);
  });

  it('reports nothing for the traps', () => {
    expect(at(r).filter((x) => x.includes('traps-should-not-flag/'))).toEqual([]);
  });

  it('catches the tricky cases, including CRLF/BOM and spaces in file names', () => {
    for (const [rule, file, line] of [
      ['LL-SECRET-001', 'tricky-should-flag/secret-in-comment.ts', 2],
      ['LL-SECRET-001', 'tricky-should-flag/fixtures.json', 3],
      ['LL-SQLI-003', 'tricky-should-flag/multiline-sql.js', 7],
      ['LL-EXEC-004', 'tricky-should-flag/aliased-exec.mjs', 4],
      ['LL-CONFIG-006', 'tricky-should-flag/cors-reflect.ts', 2],
      ['LL-SECRET-001', 'deep/a/b/c/d/e/windows-crlf-bom.ts', 2],
      ['LL-EXEC-004', 'deep/a/b/c/d/e/my file (copy).ts', 1],
    ] as const) expect(has(r, rule, file, line), `${rule} ${file}:${line}`).toBe(true);
  });
});

describe('rescan: shopfast-api -> shopfast-api-fixed', () => {
  it('classifies fixed, unfixed, new and missing-file findings', async () => {
    const before = await scanFolder(join(root, 'shopfast-api'));
    const after = await scanFolder(join(root, 'shopfast-api-fixed'));
    const c = compareScans(before, after);
    const by = (s: string) => c.entries.filter((e) => e.status === s).map((e) => `${e.finding.ruleId} ${(e.current ?? e.finding).file}`);

    expect(by('new')).toEqual(['LL-EXEC-004 src/utils/backup.ts']);
    expect(by('file-not-rescanned').every((x) => x.endsWith(' .env'))).toBe(true);
    expect(by('still-present')).toEqual(expect.arrayContaining([
      'LL-EXEC-004 src/routes/files.ts', 'LL-SQLI-003 src/routes/orders.ts', 'LL-XSS-005 src/routes/users.ts',
    ]));
    const gone = by('no-longer-detected');
    expect(gone).toEqual(expect.arrayContaining([
      'LL-SECRET-001 src/config/keys.ts', 'LL-RATE-002 src/routes/auth.ts', 'LL-AUTHZ-007 src/routes/admin.ts',
      'LL-SQLI-003 src/db/queries.ts', 'LL-SQLI-003 src/routes/admin.ts', 'LL-CONFIG-006 src/index.ts',
    ]));
  });
});

const kindsAt = (r: ScanResult) => new Set(r.findings.map((f) => `${f.ruleId}:${f.kind} ${f.file}:${f.line}`));

describe('test-projects/vibe-ai-saas (FastAPI + React + Supabase)', () => {
  let r: ScanResult;
  beforeAll(async () => (r = await scanFolder(join(root, 'vibe-ai-saas'))));

  it('finds every planted issue', () => {
    const expected = [
      'LL-SECRET-001:known-format .env:2', // Supabase service_role
      'LL-SECRET-001:known-format .env:3', // OpenAI
      'LL-SECRET-001:known-format .env:4', // Stripe webhook secret
      'LL-SECRET-001:client-exposed frontend/.env:3', // VITE_OPENAI_API_KEY
      'LL-SECRET-001:client-exposed frontend/src/lib/ai.ts:6', // dangerouslyAllowBrowser
      'LL-RATE-002:auth-no-limit backend/app/routers/auth.py:8',
      'LL-RATE-002:account-no-limit backend/app/routers/auth.py:16',
      'LL-RATE-002:account-no-limit backend/app/routers/auth.py:22',
      'LL-RATE-002:ai-no-limit backend/app/routers/ai.py:9',
      'LL-RATE-002:ai-no-limit backend/app/routers/ai.py:15',
      'LL-RATE-002:payment-no-limit backend/app/routers/billing.py:10',
      'LL-SQLI-003:sql-python-format backend/app/routers/auth.py:11',
      'LL-SQLI-003:postgrest-filter frontend/src/lib/supabase.ts:6',
      'LL-EXEC-004:spawn-shell backend/app/routers/admin.py:16',
      'LL-XSS-005:server-html backend/app/routers/documents.py:20',
      'LL-XSS-005:template-unescaped backend/templates/share.html:4',
      'LL-XSS-005:react-dangerous-html frontend/src/components/Preview.tsx:4',
      'LL-CONFIG-006:cors-open backend/app/main.py:8',
      'LL-CONFIG-006:debug-mode backend/app/main.py:6',
      'LL-AUTHZ-007:route-no-auth backend/app/routers/admin.py:14',
      'LL-AUTHZ-007:admin-no-role backend/app/routers/admin.py:9',
      'LL-AUTHZ-007:idor backend/app/routers/documents.py:10',
      'LL-AUTH-008:jwt-weak-secret backend/app/security.py:9',
      'LL-AUTH-008:password-plaintext backend/app/security.py:14',
      'LL-AUTH-008:jwt-no-expiry backend/app/security.py:18',
      'LL-AUTH-008:jwt-no-expiry backend/app/security.py:22',
      'LL-AUTH-008:insecure-random backend/app/security.py:26',
      'LL-AUTH-008:jwt-alg-none backend/app/security.py:32',
      'LL-AUTH-008:token-localstorage frontend/src/lib/session.ts:3',
      'LL-AUTH-008:refresh-no-rotation backend/app/routers/auth.py:27',
      'LL-DATA-009:rls-missing supabase/migrations/20250101000000_init.sql:10',
      'LL-DATA-009:rls-permissive supabase/migrations/20250101000000_init.sql:17',
      'LL-INPUT-010:ssrf backend/app/routers/documents.py:26',
      'LL-INPUT-010:path-traversal backend/app/routers/documents.py:32',
    ];
    const got = kindsAt(r);
    for (const e of expected) expect(got.has(e), e).toBe(true);
    expect(r.errors).toEqual([]);
  });

  it('does not flag the safe parts', () => {
    const files = new Set(r.findings.map((f) => f.file));
    for (const f of ['backend/app/db.py', 'frontend/src/components/SafeText.tsx']) expect(files.has(f), f).toBe(false);
    // the public Supabase anon key is not a secret
    expect(r.findings.some((f) => f.file === 'frontend/.env' && f.line === 2)).toBe(false);
    // documents.documents has RLS + an owner policy
    expect(r.findings.some((f) => f.ruleId === 'LL-DATA-009' && f.line === 1)).toBe(false);
  });
});

describe('test-projects/django-shop (Django + DRF)', () => {
  let r: ScanResult;
  beforeAll(async () => (r = await scanFolder(join(root, 'django-shop'))));

  it('finds every planted issue', () => {
    const expected = [
      'LL-AUTH-008:jwt-weak-secret shop/settings.py:1',
      'LL-CONFIG-006:debug-mode shop/settings.py:2',
      'LL-CONFIG-006:insecure-setting shop/settings.py:3',
      'LL-CONFIG-006:cors-open shop/settings.py:6',
      'LL-CONFIG-006:insecure-setting shop/settings.py:7',
      'LL-SECRET-001:generic-assignment shop/settings.py:14',
      'LL-SECRET-001:generic-assignment shop/settings.py:19',
      'LL-SQLI-003:sql-python-format store/views.py:16',
      'LL-XSS-005:python-mark-safe store/views.py:18',
      'LL-CONFIG-006:csrf-disabled store/views.py:21',
      'LL-INPUT-010:open-redirect store/views.py:29',
      'LL-AUTHZ-007:idor store/views.py:33',
      'LL-AUTHZ-007:route-no-auth store/views.py:38',
      'LL-EXEC-004:unsafe-deserialize store/views.py:53',
      'LL-XSS-005:template-unescaped store/templates/store/review.html:1',
    ];
    const got = kindsAt(r);
    for (const e of expected) expect(got.has(e), e).toBe(true);
    expect(r.findings).toHaveLength(expected.length);
  });
});

describe('no planted secret ever leaves unmasked', () => {
  it('across all test projects: findings, prompts and exports', async () => {
    const raw = [
      'sk-proj-FAKEabc123def456ghi789', 'ghp_FAKE1234567890abcdef', 're_FAKEsendgrid_1234567890abcdef', 'M@ilgun-Prod-Passw0rd!',
      'SuperAdmin#2024!', 'Shopfast-Db-Pass-2024', 'a8f5f167f44f4964e6c998dee827110c', 'sk_test_51FAKEshopfast',
      'whsec_FAKE9f8e7d6c5b4a', 'Dashb0ard-Admin-2024', 'sk-ant-api03-FAKE', '4c1f9e2b7a8d3e6f0a5b9c2d7e1f8a3b',
      'sk_test_FAKEpublicExposed', 'AKIAFAKEOLDKEY123456', 'glFAKE-Pr1vate-T0ken', 'AIzaSyFAKE',
      'sk-proj-FAKEvibeSaasKey', 'sk-proj-FAKEfrontendLeak', 'whsec_FAKEabcdefghij', 'FAKEsignatureFAKEsignature0123',
      'Sh0p-Prod-Pa55!', 'mailFAKE-9a8b7c6d5e', 'django-insecure-8x$FAKE', 'supersecret',
    ];
    for (const p of ['shopfast-api', 'nextjs-dashboard', 'edge-cases', 'vibe-ai-saas', 'django-shop']) {
      const r = await scanFolder(join(root, p));
      const text = [JSON.stringify(r.findings), ...r.findings.map(buildFixPrompt), toJson(r), toText(r)].join('\n');
      for (const s of raw) expect(text, `${p} leaks ${s}`).not.toContain(s);
    }
  });
});
