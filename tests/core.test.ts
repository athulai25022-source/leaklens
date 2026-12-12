import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { SAMPLE, loadDir, scanDir, scanSource } from './helpers';
import { lexJs } from '../src/scanner/lex';
import { maskSecretsInText } from '../src/scanner/secrets';
import { intake, classifyPath } from '../src/scanner/files';
import { compareScans } from '../src/scanner/compare';
import { buildFixPrompt } from '../src/scanner/prompt';
import { toJson, toText } from '../src/scanner/report';
import { scan } from '../src/scanner/engine';

const RAW_SECRETS = [
  'sk_test_51FAKEa1b2c3d4e5f6g7h8i9j0kLmNoPq',
  'AKIAIOSFODNN7EXAMPLE',
  'Pr0d-Db!pass_2024x',
  's3cr3t-Pa55w0rd-real',
  '9f8e7d6c5b4a39281706f5e4d3c2b1a0',
  'MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw',
];

describe('secret masking', () => {
  it('never exposes raw secrets in findings, prompts or exports', async () => {
    const r = await scanDir(join(SAMPLE, 'vulnerable'));
    const everything = [
      JSON.stringify(r.findings),
      ...r.findings.map(buildFixPrompt),
      toJson(r),
      toText(r),
    ].join('\n');
    for (const s of RAW_SECRETS) expect(everything).not.toContain(s);
    expect(everything).toContain('•');
  });

  it('keeps non-secret code readable', () => {
    expect(maskSecretsInText('const password = getPassword();')).toBe('const password = getPassword();');
    expect(maskSecretsInText('const passwordField = "password";')).toBe('const passwordField = "password";');
  });

  it('masks credentials in connection URLs', () => {
    const out = maskSecretsInText('const url = "postgres://admin:Sup3rS3cretPw@db.internal:5432/app";');
    expect(out).not.toContain('Sup3rS3cretPw');
  });

  it('every secret finding prompt asks to revoke and replace the key', async () => {
    const r = await scanDir(join(SAMPLE, 'vulnerable'));
    const secrets = r.findings.filter((f) => f.isSecret);
    expect(secrets.length).toBeGreaterThan(0);
    for (const f of secrets) expect(buildFixPrompt(f)).toMatch(/revoke\/rotate it .* replace it/);
  });
});

describe('fix prompt', () => {
  it('contains location, problem, snippet, secure behaviour, scope limits, test and a confirm step', async () => {
    const r = await scanDir(join(SAMPLE, 'vulnerable'));
    const f = r.findings.find((x) => x.ruleId === 'LL-SQLI-003')!;
    const p = buildFixPrompt(f);
    expect(p).toContain(`File: ${f.file}`);
    expect(p).toContain(`Line: ${f.line}`);
    expect(p).toContain('## Problem');
    expect(p).toContain('```');
    expect(p).toContain('## Step 1: Confirm the issue is real');
    expect(p).toContain('## Step 2: Expected secure behaviour');
    expect(p).toContain('Change only what is needed');
    expect(p).toContain('Do not break existing features');
    expect(p).toContain('## Step 4: Prove it with a test');
  });
});

describe('lexer', () => {
  it('blanks comments but keeps line structure', () => {
    const src = "a(); // eval(x)\n/* exec(y) */ b();";
    const { code } = lexJs(src);
    expect(code).not.toContain('eval');
    expect(code).not.toContain('exec');
    expect(code.split('\n')).toHaveLength(2);
    expect(code.length).toBe(src.length);
  });
  it('handles regex literals, nested templates and JSX closing tags', () => {
    const src = "const r = /['\"`]/g; const t = `a ${`b ${c}`} d`; const j = <div>x</div>; const s = 'ok';";
    const { strings } = lexJs(src);
    expect(strings.map((s) => s.value)).toContain('ok');
    expect(strings.some((s) => s.quote === '`' && s.interpolated)).toBe(true);
  });
  it('detects tagged templates', () => {
    const { strings } = lexJs('const q = sql`SELECT * FROM t WHERE id = ${id}`; const u = `SELECT * FROM t WHERE id = ${id}`;');
    expect(strings.map((s) => s.tagged)).toEqual([true, false]);
  });
});

describe('rule edge cases', () => {
  it('ignores issues that only appear in comments', async () => {
    const r = await scanSource('a.ts', '// eval(userInput)\n/* db.query(`SELECT * FROM users WHERE id = ${req.params.id}`) */\n');
    expect(r.findings).toHaveLength(0);
  });
  it('does not confuse regex.exec with child_process exec', async () => {
    const r = await scanSource('a.ts', "import cp from 'child_process';\nconst m = /x/.exec(input);\ncp.exec('ls -la');\n");
    expect(r.findings.filter((f) => f.ruleId === 'LL-EXEC-004')).toHaveLength(0);
  });
  it('flags a Next.js admin API route with no session check, not one with getServerSession', async () => {
    const bad = await scanSource('app/api/admin/users/route.ts', 'export async function GET() { return Response.json(await db.user.findMany()); }');
    const signedInOnly = await scanSource('app/api/admin/users/route.ts', 'export async function GET() { const s = await getServerSession(); if (!s) return new Response(null, { status: 401 }); return Response.json([]); }');
    const good = await scanSource('app/api/admin/users/route.ts', "export async function GET() { const s = await getServerSession(); if (!s || s.user.role !== 'admin') return new Response(null, { status: 403 }); return Response.json([]); }");
    expect(bad.findings.map((f) => f.kind)).toContain('route-no-auth');
    expect(signedInOnly.findings.map((f) => f.kind)).toEqual(['admin-no-role']);
    expect(good.findings).toHaveLength(0);
  });
  it('lowers confidence when a protection exists in another scanned file', async () => {
    const r = await scan([
      { path: 'routes/auth.ts', kind: 'js', content: "router.post('/login', handler);" },
      { path: 'app.ts', kind: 'js', content: "import rateLimit from 'express-rate-limit'; app.use(rateLimit({ limit: 100 }));" },
    ]);
    const f = r.findings.find((x) => x.ruleId === 'LL-RATE-002')!;
    expect(f.confidence).toBe('low');
    expect(f.detail).toContain('app.ts');
  });
  it('ignores placeholder values in .env.example', async () => {
    const r = await scanSource('.env.example', 'API_KEY=your-api-key-here\nSECRET=changeme\n', 'env');
    expect(r.findings).toHaveLength(0);
  });
  it('flags secrets in JSON config', async () => {
    const r = await scanSource('config.json', '{ "apiKey": "AIzaSyD-FAKEfakeFAKEfake0123456789abcde" }', 'json');
    expect(r.findings[0]?.ruleId).toBe('LL-SECRET-001');
  });
  it('a rule crash is isolated and reported, not fatal', async () => {
    const boom = { id: 'X-1', name: 'boom', summary: '', kinds: {}, appliesTo: ['js' as const], run: () => { throw new Error('kaboom'); } };
    const r = await scan([{ path: 'a.ts', kind: 'js', content: 'x' }], { rules: [boom] });
    expect(r.errors).toEqual([{ path: 'a.ts', ruleId: 'X-1', message: 'kaboom' }]);
  });
});

describe('file intake', () => {
  const file = (path: string, content: string | Error, size = typeof content === 'string' ? content.length : 10) => ({
    path,
    size,
    read: () => (content instanceof Error ? Promise.reject(content) : Promise.resolve(content)),
  });
  it('skips excluded folders, unsupported, empty, binary, large, minified and unreadable files', async () => {
    const r = await intake([
      file('node_modules/x/index.js', 'eval(a)'),
      file('dist/app.js', 'eval(a)'),
      file('logo.png', 'x'),
      file('empty.ts', ''),
      file('blank.ts', '   \n'),
      file('bin.js', 'abc\u0000def'),
      file('huge.js', 'x', 5 * 1024 * 1024),
      file('vendor.min.js', 'x'),
      file('bundle.js', 'a'.repeat(6000)),
      file('broken.ts', new Error('denied')),
      file('ok.ts', 'const a = 1;'),
      file('.env.local', 'A=1'),
      file('package-lock.json', '{}'),
    ]);
    expect(r.files.map((f) => f.path)).toEqual(['ok.ts', '.env.local', 'package-lock.json']);
    const reasons = Object.fromEntries(r.skipped.map((s) => [s.path, s.reason]));
    expect(reasons).toMatchObject({
      'node_modules/x/index.js': 'excluded-folder',
      'dist/app.js': 'excluded-folder',
      'logo.png': 'media',
      'empty.ts': 'empty',
      'blank.ts': 'empty',
      'bin.js': 'binary',
      'huge.js': 'too-large',
      'vendor.min.js': 'minified',
      'bundle.js': 'minified',
      'broken.ts': 'unreadable',
    });
  });
  it('classifies paths', () => {
    expect(classifyPath('src/a.tsx')).toBe('js');
    expect(classifyPath('types/a.d.ts')).toBe('unsupported-type');
    expect(classifyPath('.env.production')).toBe('env');
    expect(classifyPath('tsconfig.json')).toBe('json');
  });
});

describe('rescan comparison', () => {
  it('reports no longer detected, still present, new and file-not-rescanned', async () => {
    const before = await scanDir(join(SAMPLE, 'vulnerable'));
    const fixed = loadDir(join(SAMPLE, 'safe'));
    // keep one issue unfixed (shifted by a line) and introduce a new one
    const vulnerableAdmin = readFileSync(join(SAMPLE, 'vulnerable/src/routes/admin.ts'), 'utf8');
    const files = fixed.map((f) =>
      f.path === 'src/routes/admin.ts' ? { ...f, content: '// moved\n' + vulnerableAdmin } : f,
    );
    files.push({ path: 'src/new.ts', kind: 'js', content: 'export const run = (s: string) => eval(s);' });
    const after = await scan(files);
    const cmp = compareScans(before, after);
    const adminCount = before.findings.filter((f) => f.file === 'src/routes/admin.ts').length;
    expect(adminCount).toBeGreaterThanOrEqual(2); // two unauthenticated admin routes (+ IDOR on :id)
    expect(cmp.counts['still-present']).toBe(adminCount);
    expect(cmp.counts.new).toBe(1);
    expect(cmp.counts['file-not-rescanned']).toBe(before.findings.filter((f) => f.file === '.env').length);
    expect(cmp.counts['no-longer-detected']).toBe(before.findings.length - adminCount - cmp.counts['file-not-rescanned']);
    const still = cmp.entries.find((e) => e.status === 'still-present')!;
    expect(still.current!.line).toBe(still.finding.line + 1);
  });
});
