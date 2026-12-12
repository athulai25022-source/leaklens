import { lineAt } from '../lex';
import { isSensitiveName, jwtRole, looksLikeSecretValue, SECRET_PATTERNS } from '../secrets';
import type { AnalyzedFile, FindingContent, ProjectHit, Rule, RuleHit, ScanContext } from '../types';
import { SECRET_FILE } from './dataHandling';
import { dedupe, isClientFile, matchAll, perScan, shortHash } from './util';

const isExampleEnv = (path: string) => /\.env\.(?:example|sample|template|dist|defaults)$|\.env\.[\w-]*example$|(?:^|\/)example\.env$/i.test(path);

/** Env var prefixes that bundlers inline into browser JavaScript. */
const PUBLIC_PREFIX = /^(?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC|VUE_APP|GATSBY|SVELTEKIT_PUBLIC)_/;
/** Names that must never be public. */
const MUST_BE_PRIVATE =
  /SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|ADMIN_KEY|OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|REPLICATE|ELEVENLABS|HUGGING|DEEPSEEK|PERPLEXITY|COHERE|TOGETHER|FIREWORKS|XAI_|STRIPE_SK|SK_LIVE|RESEND|SENDGRID|TWILIO_AUTH|DATABASE_URL|DB_URL|MONGO(?:DB)?_URI|POSTGRES/i;

const BASE: Omit<FindingContent, 'title'> = {
  why:
    'A credential written into source code (or a file shipped with it) can be read by anyone who gets the code: teammates, a public repository, a leaked build, or the browser if it is bundled into frontend code. Deleting it later does not remove it from version history.',
  attackScenario: [
    'Someone obtains the code: a public or leaked repository, a shared zip, or the JavaScript bundle your site serves.',
    'They search it for key-like strings and find this credential.',
    'They use it as your app: running up AI or email bills, reading data, or changing records the key can access.',
  ],
  fix: [
    'Treat the credential as exposed: revoke or rotate it in the provider dashboard and create a new one.',
    'Load the new value at runtime from an environment variable or secret manager on the server (process.env.X / os.environ["X"]).',
    'Make sure .env files are listed in .gitignore and never bundled into client-side code.',
    'If the key was ever committed, purge it from version history (e.g. git filter-repo) after rotating.',
  ],
  secureBehaviour:
    'No credential values appear in source or config files. Secrets are read from environment variables or a secret manager on the server only, and the app fails with a clear error if one is missing.',
  test:
    'Add a startup check/test that the app throws a clear error when the environment variable is missing, and a CI check (e.g. gitleaks or a grep) that fails if this key prefix appears in the repository.',
  verifyHint:
    'Check whether the value is a real credential (not a placeholder, test fixture or intentionally public key) and whether this file is committed or shipped.',
  references: [
    { id: 'CWE-798', label: 'Use of Hard-coded Credentials' },
    { id: 'OWASP A07:2021', label: 'Identification and Authentication Failures' },
  ],
};

const CLIENT: Omit<FindingContent, 'title'> = {
  why:
    'Anything referenced from browser code is shipped to every visitor. Environment variables with prefixes like VITE_, NEXT_PUBLIC_ or REACT_APP_ are copied into the JavaScript bundle at build time, so the "secret" can be read with the browser dev tools. With an AI, payment or database admin key, anyone can use your account.',
  attackScenario: [
    'A visitor opens your site and looks through the downloaded JavaScript or network requests.',
    'They find the key that the frontend uses to call the provider directly.',
    'They reuse it from their own scripts: spending your AI credits, sending email as you, or bypassing database security (e.g. a Supabase service_role key ignores Row Level Security).',
  ],
  fix: [
    'Rotate the exposed key in the provider dashboard.',
    'Move the call to the server: a backend route, server action, or Supabase Edge Function that holds the key in a non-public env var.',
    'The frontend calls your server route, which checks the user is signed in and rate-limits before calling the provider.',
    'For Supabase, only the anon key may be used in the browser; protect data with Row Level Security policies.',
  ],
  secureBehaviour:
    'The browser bundle contains no secret keys. Calls needing secrets go through a server endpoint that authenticates the user, rate-limits, and keeps the key in a server-only environment variable.',
  test:
    'Build the frontend and assert (in CI) that the output bundle does not contain the key prefix or the env var name; add a test that the new server route rejects unauthenticated requests.',
  verifyHint:
    'Check whether this file really runs in the browser and whether the key is a secret (anon/publishable keys are designed to be public).',
  references: [
    { id: 'CWE-200', label: 'Exposure of Sensitive Information' },
    { id: 'CWE-798', label: 'Use of Hard-coded Credentials' },
  ],
};

export const secretsRule: Rule = {
  id: 'LL-SECRET-001',
  name: 'Secrets and exposed API keys',
  summary: 'API keys, tokens, passwords and private keys in code, config, .env, infrastructure and mobile files; private key and credential files; and secrets exposed to browser code. The same secret found in several files is reported once.',
  appliesTo: ['js', 'py', 'json', 'env', 'config', 'template', 'sql', 'rules', 'deps', 'mobile', 'iac', 'source'],
  kinds: {
    'known-format': { title: 'Possible hardcoded credential', ...BASE },
    'generic-assignment': { title: 'Possible hardcoded secret value', ...BASE },
    'env-file': {
      title: 'Secret value in environment file',
      ...BASE,
      why:
        'This environment file contains what looks like a real secret. That is normal for local development, but if the file is committed to version control, uploaded, or deployed with the frontend, the secret is exposed.',
      verifyHint:
        'Check whether this .env file is listed in .gitignore, has ever been committed (git log -- <file>), or is bundled into client-side code. If it is local-only and ignored, rotating may not be needed.',
    },
    'client-exposed': { title: 'Secret exposed to browser code', ...CLIENT },
    'public-key-note': {
      title: 'Public client key: make sure backend rules protect your data',
      ...BASE,
      why:
        'This looks like a key that is designed to be public (for example a Firebase web API key). It is not a secret by itself, but anyone can use it to call your backend directly, so your data is only as safe as your database security rules and API key restrictions.',
      fix: [
        'Keep the key, but restrict it in the provider console (allowed domains / APIs).',
        'Make sure Firestore/Storage rules or Supabase Row Level Security policies deny access by default and only allow what each user should see.',
      ],
      secureBehaviour: 'Using the public key directly, an unauthenticated client cannot read or write data beyond what the security rules explicitly allow.',
      test: 'Using only the public key and no user session, try to read and write a protected collection/table in a test and assert it is denied.',
      verifyHint: 'Confirm this is the public client key and check the database security rules / RLS policies.',
    },
    'secret-file': {
      ...BASE,
      title: 'Private key or credentials file in the project',
      why: 'A private key, keystore or credentials file is part of the uploaded project. Anyone with access to the code can use it to impersonate your servers, sign apps or access cloud accounts.',
      attackScenario: ['Someone obtains the repository or a deployed copy.', 'They use the key or credentials file directly.', 'They access cloud resources, decrypt traffic or sign malicious builds.'],
      verifyHint: 'LeakLens does not open binary key files: check the content. Public certificates and keys generated only for tests are fine.',
    },
  },

  run(file: AnalyzedFile, ctx: ScanContext): RuleHit[] {
    const hits: RuleHit[] = [];
    const exampleEnv = isExampleEnv(file.path);
    const publicClientCtx = /firebaseapp\.com|initializeApp\s*\(|firebaseConfig/.test(file.content);

    // 1. Known credential formats anywhere in the file (including comments).
    for (const p of SECRET_PATTERNS) {
      for (const m of matchAll(p.regex, file.content)) {
        const value = m[1] ?? m[0];
        let severity: RuleHit['severity'] = exampleEnv ? 'medium' : p.severity;
        let kind = 'known-format';
        let title = `Possible hardcoded secret: ${p.name}`;
        let confidence: RuleHit['confidence'] = 'high';
        if (p.name === 'Credentials in connection URL' && /^(?:password|pass|pwd|secret|changeme|root|\$\{.*|<.*>|\*+|x+|\.+)$/i.test(value)) continue;
        if (p.name === 'JSON Web Token') {
          const role = jwtRole(m[0]);
          if (role === 'anon') continue; // Supabase anon key: public by design
          if (role === 'service_role') {
            severity = 'critical';
            title = 'Possible hardcoded secret: Supabase service_role key (bypasses Row Level Security)';
          } else confidence = 'medium';
        }
        if (p.name === 'Google API key' && publicClientCtx) {
          kind = 'public-key-note';
          severity = 'low';
          title = 'Firebase web API key: check security rules and key restrictions';
          confidence = 'medium';
        }
        if (p.name === 'Twilio API key') confidence = 'medium';
        hits.push({
          kind,
          line: lineAt(file, m.index),
          severity,
          confidence,
          title,
          detail: `A value matching the known format of: ${p.name}${exampleEnv ? ' (in an example environment file)' : ''}.`,
          groupKey: `value:${shortHash(value)}`,
        });
      }
    }

    // 2. Sensitive name assigned a literal value.
    const configLike = file.kind === 'config' || file.kind === 'iac' || (file.kind === 'mobile' && !/\.(?:xml|plist|entitlements)$/i.test(file.path));
    if (file.kind === 'env' || configLike) {
      if (!exampleEnv && !/(?:^|\/)\.gitignore$/.test(file.path)) {
        const re =
          file.kind === 'env'
            ? /^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.-]*)[ \t]*=[ \t]*(["']?)([^\n#"']*)\2/gm
            : /^[ \t]*(?:-[ \t]*)?(?:ENV[ \t]+|ARG[ \t]+|export[ \t]+)?["']?([A-Za-z_][\w.-]*)["']?[ \t]*[:=][ \t]*(["']?)([^\n#"'\s]*)\2/gm;
        for (const m of matchAll(re, file.code)) {
          const [, name, , value] = m;
          if (!isSensitiveName(name) || !looksLikeSecretValue(value) || /^\$\{?|^\{\{/.test(value)) continue;
          if (PUBLIC_PREFIX.test(name)) {
            if (MUST_BE_PRIVATE.test(name.replace(PUBLIC_PREFIX, ''))) {
              hits.push({
                kind: 'client-exposed',
                line: lineAt(file, m.index),
                severity: 'critical',
                confidence: 'high',
                title: 'Secret in a public (browser-exposed) environment variable',
                detail: `${name} uses a prefix that bundlers copy into browser JavaScript, but its name says it is a secret.`,
                groupKey: `env:${name}`,
              });
            }
            continue;
          }
          hits.push({
            kind: file.kind === 'env' ? 'env-file' : 'generic-assignment',
            line: lineAt(file, m.index),
            severity: 'high',
            confidence: 'medium',
            detail: `${name} is set to a value that looks like a real secret.`,
            groupKey: `value:${shortHash(value)}`,
          });
        }
      }
    } else if (file.kind === 'js' || file.kind === 'py' || file.kind === 'json' || file.kind === 'template' || file.kind === 'source') {
      const source = file.kind === 'js' || file.kind === 'py' ? file.code : file.content;
      for (const m of matchAll(/(["']?)([A-Za-z_$][\w$.-]*)\1\s*(?::|=|\?\?=|\|\|=)\s*[rbu]?(["'`])([^"'`\n]{8,500})\3/g, source)) {
        const [, , name, quote, value] = m;
        if (quote === '`' && value.includes('${')) continue;
        if (!isSensitiveName(name.split('.').pop() ?? name) || !looksLikeSecretValue(value)) continue;
        if (publicClientCtx && /^AIza/.test(value)) continue; // handled as public-key-note
        if (/^django-insecure-/.test(value)) continue; // reported by LL-AUTH-008 as a weak SECRET_KEY
        hits.push({
          kind: 'generic-assignment',
          line: lineAt(file, m.index),
          severity: 'high',
          confidence: 'medium',
          detail: `"${name}" is assigned a literal value that looks like a real credential.`,
          groupKey: `value:${shortHash(value)}`,
        });
      }
    }

    // Android strings.xml / iOS plist: <string name="api_key">…</string>, <key>API_KEY</key><string>…</string>
    if (file.kind === 'mobile' && /\.(?:xml|plist)$/i.test(file.path)) {
      for (const m of matchAll(/<string\s+name="([^"]+)"[^>]*>([^<]{8,500})<\/string>|<key>([^<]+)<\/key>\s*<string>([^<]{8,500})<\/string>/g, file.content)) {
        const name = m[1] ?? m[3];
        const value = m[2] ?? m[4];
        if (!isSensitiveName(name) || !looksLikeSecretValue(value) || /^\$\(|^@string\//.test(value)) continue;
        hits.push({ kind: 'generic-assignment', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', detail: `"${name}" is set to a value that looks like a real credential. Values in app resources ship inside the app package and can be extracted.`, groupKey: `value:${shortHash(value)}` });
      }
    }

    // 3. Secrets referenced from browser code.
    if (file.kind === 'js') {
      for (const m of matchAll(/\b(?:import\.meta\.env|process\.env)\.((?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|VUE_APP|GATSBY|PUBLIC)_\w+)/g, file.code)) {
        if (!MUST_BE_PRIVATE.test(m[1].replace(PUBLIC_PREFIX, ''))) continue;
        hits.push({
          kind: 'client-exposed',
          line: lineAt(file, m.index),
          severity: 'critical',
          confidence: 'high',
          title: 'Secret read from a public (browser-exposed) environment variable',
          detail: `${m[1]} is a public env var (inlined into the browser bundle at build time), but its name says it holds a secret.`,
          groupKey: `env:${m[1]}`,
        });
      }
      for (const m of matchAll(/dangerouslyAllowBrowser\s*:\s*true/g, file.code)) {
        hits.push({
          kind: 'client-exposed',
          line: lineAt(file, m.index),
          severity: 'critical',
          confidence: 'high',
          title: 'AI API key used directly from the browser',
          detail: 'dangerouslyAllowBrowser: true lets the AI SDK run in the browser, which means the API key is shipped to every visitor.',
        });
      }
      if (isClientFile(file)) {
        for (const m of matchAll(/new\s+(?:OpenAI|Anthropic|Groq|Mistral|GoogleGenerativeAI|GoogleGenAI)\s*\(|https:\/\/api\.(?:openai|anthropic|groq|mistral|deepseek|perplexity|x)\.(?:com|ai)\//g, file.code)) {
          hits.push({
            kind: 'client-exposed',
            line: lineAt(file, m.index),
            severity: 'high',
            confidence: 'medium',
            title: 'AI provider called directly from browser code',
            detail: 'This file looks like frontend code and calls an AI provider directly, so the API key must be available in the browser.',
          });
        }
      }
    }

    // .env with secrets but the root .gitignore does not ignore it
    if (file.kind === 'env' && !exampleEnv && hits.some((h) => h.severity === 'high' || h.severity === 'critical')) {
      const gi = perScan(ctx, 'gitignore', () => ctx.files.find((f) => f.path === '.gitignore')?.content ?? null);
      if (gi !== null && !/^\s*\/?(?:\*\*\/)?(?:\.env\*?|\.env\.\*|\*\.env|\.env\.local|\.env\*\.local)\s*$/m.test(gi)) {
        for (const h of hits) {
          h.severity = 'critical';
          h.detail += ' The root .gitignore does not list .env files, so this file is likely committed.';
        }
      }
    }

    // Keep the most specific finding per line.
    const rank = (h: RuleHit) => (h.kind === 'client-exposed' ? 3 : h.kind === 'known-format' ? 2 : h.kind === 'public-key-note' ? 1 : 0);
    const byLine = new Map<number, RuleHit>();
    for (const h of dedupe(hits)) {
      const prev = byLine.get(h.line);
      if (!prev || rank(h) > rank(prev)) byLine.set(h.line, h);
    }
    return [...byLine.values()];
  },

  runProject(ctx: ScanContext): ProjectHit[] {
    const hits: ProjectHit[] = [];
    for (const p of ctx.allPaths) {
      if (/(?:^|\/)(?:node_modules|\.git|vendor|dist|build|\.next|\.venv|venv|Pods)\//.test(p) || !SECRET_FILE.test(p)) continue;
      if (/\.(?:asc|gpg)$/i.test(p) && /(?:^|\/)(?:KEYS|pubkey|public)[^/]*$/i.test(p)) continue;
      if (/(?:^|\/)[^/]*(?:pub|public|cert|chain|(?:^|[._-])ca)[^/]*\.(?:pem|key)$/i.test(p)) continue;
      const fixture = /(?:^|\/)(?:tests?|__tests__|fixtures?|testdata|test-data|examples?|samples?|mocks?)\//i.test(p);
      hits.push({ file: p, line: 1, kind: 'secret-file', severity: fixture ? 'medium' : 'high', confidence: fixture ? 'low' : 'medium', detail: `${p.split('/').pop()} looks like a private key, keystore or credentials file.` });
    }
    return hits;
  },
};
