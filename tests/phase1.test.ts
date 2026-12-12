import { describe, expect, it } from 'vitest';
import { scan } from '../src/scanner/engine';
import { classifyPath } from '../src/scanner/files';
import { lexPy } from '../src/scanner/lex';
import { buildFixPrompt } from '../src/scanner/prompt';
import { toJson, toText } from '../src/scanner/report';
import { maskSecretsInText } from '../src/scanner/secrets';
import type { FileKind } from '../src/scanner/types';
import { scanSource } from './helpers';

const kinds = async (path: string, content: string, kind: FileKind) =>
  (await scanSource(path, content, kind)).findings.map((f) => `${f.ruleId}:${f.kind}`);

const b64url = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const fakeJwt = (payload: object) => `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}.FAKEsignatureFAKEsignature0123`;

describe('file intake for phase 1 languages', () => {
  it('classifies Python, config, template, SQL and rules files', () => {
    expect(classifyPath('api/main.py')).toBe('py');
    expect(classifyPath('app/page.vue')).toBe('js');
    expect(classifyPath('src/routes/+page.svelte')).toBe('js');
    expect(classifyPath('docker-compose.yml')).toBe('config');
    expect(classifyPath('Dockerfile')).toBe('config');
    expect(classifyPath('pyproject.toml')).toBe('deps');
    expect(classifyPath('templates/index.html')).toBe('template');
    expect(classifyPath('supabase/migrations/1_init.sql')).toBe('sql');
    expect(classifyPath('firestore.rules')).toBe('rules');
    expect(classifyPath('poetry.lock')).toBe('deps');
    expect(classifyPath('pnpm-lock.yaml')).toBe('deps');
    expect(classifyPath('bun.lockb')).toBe('unsupported-type');
    expect(classifyPath('.venv/lib/site.py')).toBe('excluded-folder');
    expect(classifyPath('venv/lib/x.py')).toBe('excluded-folder');
    expect(classifyPath('main.go')).toBe('source');
    expect(classifyPath('android/app/src/main/AndroidManifest.xml')).toBe('mobile');
    expect(classifyPath('ios/App/Info.plist')).toBe('mobile');
    expect(classifyPath('infra/main.tf')).toBe('iac');
    expect(classifyPath('assets/logo.png')).toBe('media');
    expect(classifyPath('backup/prod.sqlite')).toBe('unsupported-type');
  });
});

describe('Python lexer', () => {
  it('blanks comments, records strings and marks f-strings', () => {
    const src = 'x = f"SELECT {a}"  # secret = "AKIA0000000000000000"\ny = """multi\nline"""\nz = rb\'raw\'\n';
    const { code, strings } = lexPy(src);
    expect(code).not.toContain('secret');
    expect(code.length).toBe(src.length);
    expect(strings.map((s) => [s.prefix ?? '', s.value, s.interpolated])).toEqual([
      ['f', 'SELECT {a}', true],
      ['', 'multi\nline', false],
      ['rb', 'raw', false],
    ]);
  });
  it('does not treat {{ }} escapes in f-strings as interpolation', () => {
    expect(lexPy('s = f"{{literal}}"').strings[0].interpolated).toBe(false);
  });
});

describe('secrets in vibe-coded stacks', () => {
  it('ignores the Supabase anon key but flags a service_role key', async () => {
    const anon = fakeJwt({ iss: 'supabase', role: 'anon' });
    const service = fakeJwt({ iss: 'supabase', role: 'service_role' });
    expect(await kinds('src/lib/supabase.ts', `export const key = "${anon}";`, 'js')).toEqual([]);
    const r = await scanSource('src/lib/admin.ts', `const k = "${service}";`);
    expect(r.findings[0].title).toContain('service_role');
    expect(r.findings[0].severity).toBe('critical');
  });
  it('flags secrets in public env vars, in .env and in browser code', async () => {
    expect(await kinds('.env.local', 'VITE_OPENAI_API_KEY=sk-proj-FAKEabcdefghijklmnopqrstuvwxyz0123456789', 'env')).toEqual(['LL-SECRET-001:client-exposed']);
    expect(await kinds('src/chat.ts', 'const c = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });', 'js')).toContain('LL-SECRET-001:client-exposed');
    expect(await kinds('.env', 'VITE_SUPABASE_URL=https://x.supabase.co\nNEXT_PUBLIC_API_BASE=https://api.example.com', 'env')).toEqual([]);
  });
  it('finds keys in Python, YAML and Dockerfiles and masks unquoted YAML values', async () => {
    expect(await kinds('app/config.py', 'GROQ_API_KEY = "gsk_FAKEabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"', 'py')).toContain('LL-SECRET-001:known-format');
    expect(await kinds('docker-compose.yml', 'services:\n  api:\n    environment:\n      - DB_PASSWORD=Pr0d-Db!pass_2024x', 'config')).toEqual(['LL-SECRET-001:generic-assignment']);
    expect(maskSecretsInText('  api_key: Zx81kLmN0pQrStUv')).not.toContain('Zx81kLmN0pQrStUv');
  });
  it('treats a Firebase web config key as a low-severity public key note', async () => {
    const r = await scanSource('src/firebase.ts', 'const firebaseConfig = { apiKey: "AIzaFAKEFAKEFAKEFAKEFAKEFAKEFAKE0123456", authDomain: "x.firebaseapp.com" }; initializeApp(firebaseConfig);');
    expect(r.findings.map((f) => [f.kind, f.severity])).toEqual([['public-key-note', 'low']]);
  });
  it('never leaks planted Python secrets into prompts or exports', async () => {
    const secret = 'sk-ant-FAKEapi03-abcdefghijklmnopqrstuvwxyz';
    const r = await scanSource('api/llm.py', `client = Anthropic(api_key="${secret}")`, 'py');
    expect(r.findings.length).toBeGreaterThan(0);
    const all = JSON.stringify(r) + r.findings.map(buildFixPrompt).join('') + toJson(r) + toText(r);
    expect(all).not.toContain(secret);
  });
  it('detects Stripe live and SendGrid keys while ignoring short non-matching tokens', async () => {
    const stripeLive = ['sk', 'live', '51FAKEa1b2c3d4e5f6g7h8i9j0kLmNoPq'].join('_');
    const sendgrid = ['SG', 'FAKEfakeFAKEfake123456', 'FAKEfakeFAKEfake1234567890abcdefghijklmnopq'].join('.');
    const r1 = await scanSource('src/pay.ts', `export const k = "${stripeLive}";`);
    expect(r1.findings.map((f) => [f.kind, f.severity])).toEqual([['known-format', 'critical']]);
    expect(JSON.stringify(r1)).not.toContain(stripeLive);

    const r2 = await scanSource('src/mail.ts', `export const sg = "${sendgrid}";`);
    expect(r2.findings.map((f) => [f.kind, f.severity])).toEqual([['known-format', 'critical']]);
    expect(JSON.stringify(r2)).not.toContain(sendgrid);

    expect(await kinds('src/safe.ts', 'export const label = "sk_live_short";\nexport const sgLabel = "SG.short.key";', 'js')).toEqual([]);
  });
});

describe('masking of signing keys in key positions', () => {
  it('masks weak defaults and literal JWT/session keys, leaves env references alone', () => {
    const cases: [string, string][] = [
      ['JWT_SECRET = os.getenv("JWT_SECRET", "supersecret")', 'supersecret'],
      ["const s = process.env.JWT_SECRET || 'secret';", "'secret'"],
      ["return jwt.sign({ sub: userId }, 'secret');", "'secret'"],
      ['jwt.encode({"sub": str(uid), "exp": x}, "keyboard cat", algorithm="HS256")', 'keyboard cat'],
      ['SECRET_KEY = "django-insecure-dev"', 'django-insecure-dev'],
      ["app.use(session({ secret: 'keyboard cat', resave: false }))", 'keyboard cat'],
    ];
    for (const [text, value] of cases) expect(maskSecretsInText(text), text).not.toContain(value);
    expect(maskSecretsInText('jwt.encode({"sub": 1, "exp": x}, k)')).toContain('"exp"');
    for (const keep of ['const x = { secret: process.env.S }', 'jwt.sign(p, process.env.JWT_SECRET!, { expiresIn: "15m" })']) expect(maskSecretsInText(keep)).toBe(keep);
  });
});

describe('rate limiting across frameworks', () => {
  it('flags FastAPI AI endpoints without slowapi, and accepts @limiter.limit', async () => {
    const bad = 'from fastapi import FastAPI\nimport openai\napp = FastAPI()\n\n@app.post("/api/generate")\nasync def generate(prompt: str):\n    return openai.chat.completions.create(model="gpt-4o", messages=[])\n';
    const good = bad.replace('@app.post', '@limiter.limit("10/minute")\n@app.post').replace('import openai', 'import openai\nfrom slowapi import Limiter');
    expect(await kinds('main.py', bad, 'py')).toContain('LL-RATE-002:ai-no-limit');
    expect(await kinds('main.py', good, 'py')).not.toContain('LL-RATE-002:ai-no-limit');
  });
  it('flags payment and password-reset routes', async () => {
    const k = await kinds('routes.ts', "router.post('/checkout', h);\nrouter.post('/forgot-password', h);\nrouter.get('/products', h);", 'js');
    expect(k).toEqual(['LL-RATE-002:payment-no-limit', 'LL-RATE-002:account-no-limit']);
  });
  it('recognises SvelteKit and Supabase Edge Function endpoints', async () => {
    expect(await kinds('src/routes/api/login/+server.ts', 'export async function POST({ request }) { return new Response(); }', 'js')).toContain('LL-RATE-002:auth-no-limit');
    expect(await kinds('supabase/functions/chat/index.ts', 'Deno.serve(async (req) => { const r = await fetch("https://api.openai.com/v1/chat/completions", {}); return r; });', 'js')).toContain('LL-RATE-002:ai-no-limit');
  });
});

describe('authorization in Python frameworks', () => {
  it('accepts FastAPI Depends(get_current_user) and flags a route without it', async () => {
    const src = 'from fastapi import FastAPI, Depends\napp = FastAPI()\n\n@app.get("/users/{user_id}/billing")\nasync def billing(user_id: int, user = Depends(get_current_user)):\n    return {}\n\n@app.delete("/admin/users/{user_id}")\nasync def remove(user_id: int):\n    return {}\n';
    const r = await scanSource('api/main.py', src, 'py');
    const authz = r.findings.filter((f) => f.ruleId === 'LL-AUTHZ-007');
    expect(authz.map((f) => [f.kind, f.line])).toEqual([['route-no-auth', 8]]);
  });
  it('flags DRF AllowAny on a sensitive view and accepts IsAdminUser', async () => {
    const bad = 'from rest_framework.views import APIView\nclass AdminUsersView(APIView):\n    permission_classes = [AllowAny]\n    def get(self, request):\n        return Response([])\n';
    const good = bad.replace('AllowAny', 'IsAdminUser');
    expect(await kinds('api/views.py', bad, 'py')).toContain('LL-AUTHZ-007:route-no-auth');
    expect(await kinds('api/views.py', good, 'py')).toEqual([]);
  });
});

describe('JWT and passwords', () => {
  it('flags hardcoded fallbacks, plain-text password compare and MD5 password hashing', async () => {
    const k = await kinds('auth.ts', "const s = process.env.JWT_SECRET || 'secret';\nif (user.password === req.body.password) ok();\nconst h = crypto.createHash('md5').update(password).digest('hex');", 'js');
    expect(k).toEqual(['LL-AUTH-008:jwt-weak-secret', 'LL-AUTH-008:password-plaintext', 'LL-AUTH-008:password-plaintext']);
  });
  it('flags PyJWT decode without pinned algorithms and with a hardcoded key', async () => {
    const k = await kinds('auth.py', 'import jwt\npayload = jwt.decode(token, "secret")\n', 'py');
    expect(k).toContain('LL-AUTH-008:jwt-alg-none');
    expect(k).toContain('LL-AUTH-008:jwt-weak-secret');
  });
});

describe('Python config and CORS', () => {
  it('flags FastAPI CORSMiddleware with * and credentials, not an allow-list', async () => {
    const bad = 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)';
    const r = await scanSource('main.py', bad, 'py');
    expect(r.findings.map((f) => [f.kind, f.severity])).toEqual([['cors-open', 'high']]);
    expect(await kinds('main.py', 'app.add_middleware(CORSMiddleware, allow_origins=[settings.FRONTEND_URL], allow_credentials=True)', 'py')).toEqual([]);
  });
  it('flags requests verify=False and yaml.load, not yaml.safe_load', async () => {
    const k = await kinds('client.py', 'import requests, yaml\nrequests.get(url, verify=False)\ncfg = yaml.load(open("c.yml"))\nok = yaml.safe_load(open("c.yml"))\n', 'py');
    expect(k).toEqual(['LL-CONFIG-006:tls-disabled', 'LL-EXEC-004:unsafe-deserialize']);
  });
  it('ignores test/dev settings files for DEBUG', async () => {
    expect(await kinds('config/settings/local.py', 'DEBUG = True', 'py')).toEqual([]);
  });
});

describe('scan of a mixed project', () => {
  it('runs every rule on every supported kind without rule errors', async () => {
    const r = await scan([
      { path: 'a.py', kind: 'py', content: 'print("hi")' },
      { path: 'b.ts', kind: 'js', content: 'export {}' },
      { path: 'c.yml', kind: 'config', content: 'a: 1' },
      { path: 'd.html', kind: 'template', content: '<p>{{ x }}</p>' },
      { path: 'e.sql', kind: 'sql', content: 'select 1;' },
      { path: 'f.rules', kind: 'rules', content: 'service cloud.firestore {}' },
      { path: 'g.json', kind: 'json', content: '{}' },
      { path: '.env', kind: 'env', content: 'A=1' },
    ]);
    expect(r.errors).toEqual([]);
    expect(r.findings).toEqual([]);
    expect(r.rulesRun).toHaveLength(14);
  });
});
