import { allDependencies } from './deps';
import type { AnalyzedFile, StackInfo } from './types';

type Category = Exclude<keyof StackInfo, 'languages'>;

/**
 * Signals: dependency names (exact or prefix), file paths, and code/import patterns.
 * Detection is best-effort and only used for context; it never changes what is reported as secure.
 */
interface Signal {
  label: string;
  cat: Category;
  deps?: RegExp;
  paths?: RegExp;
  code?: RegExp;
}

const SIGNALS: Signal[] = [
  // frameworks
  { label: 'Next.js', cat: 'frameworks', deps: /^next$/, paths: /(?:^|\/)next\.config\.[cm]?[jt]s$/ },
  { label: 'React', cat: 'frameworks', deps: /^react$/ },
  { label: 'Vue / Nuxt', cat: 'frameworks', deps: /^(?:vue|nuxt)$/, paths: /\.vue$|nuxt\.config\./ },
  { label: 'SvelteKit', cat: 'frameworks', deps: /^@sveltejs\/kit$/, paths: /\+server\.[jt]s$|svelte\.config\./ },
  { label: 'Astro', cat: 'frameworks', deps: /^astro$/, paths: /\.astro$/ },
  { label: 'Angular', cat: 'frameworks', deps: /^@angular\/core$/ },
  { label: 'Remix', cat: 'frameworks', deps: /^@remix-run\// },
  { label: 'Express', cat: 'frameworks', deps: /^express$/, code: /require\(\s*['"]express['"]\)|from\s+['"]express['"]/ },
  { label: 'Fastify', cat: 'frameworks', deps: /^fastify$/ },
  { label: 'Hono', cat: 'frameworks', deps: /^hono$/ },
  { label: 'NestJS', cat: 'frameworks', deps: /^@nestjs\/core$/ },
  { label: 'Koa', cat: 'frameworks', deps: /^koa$/ },
  { label: 'Electron', cat: 'frameworks', deps: /^electron$/ },
  { label: 'Flask', cat: 'frameworks', deps: /^flask$/, code: /from\s+flask\s+import|import\s+flask\b/ },
  { label: 'FastAPI', cat: 'frameworks', deps: /^fastapi$/, code: /from\s+fastapi\s+import/ },
  { label: 'Django', cat: 'frameworks', deps: /^django$/, paths: /(?:^|\/)manage\.py$|settings\.py$/, code: /from\s+django\b/ },
  { label: 'Django REST Framework', cat: 'frameworks', deps: /^djangorestframework$/ },
  { label: 'Streamlit', cat: 'frameworks', deps: /^streamlit$/ },
  { label: 'Gradio', cat: 'frameworks', deps: /^gradio$/ },
  { label: 'Ruby on Rails', cat: 'frameworks', deps: /^rails$/ },
  { label: 'Laravel', cat: 'frameworks', deps: /^laravel\/framework$/ },
  { label: 'Spring', cat: 'frameworks', code: /org\.springframework/ },
  { label: 'Go (net/http / Gin / Echo / Fiber)', cat: 'frameworks', deps: /gin-gonic\/gin|labstack\/echo|gofiber\/fiber/ },
  // databases / BaaS
  { label: 'Supabase', cat: 'databases', deps: /^@supabase\/|^supabase$/, paths: /(?:^|\/)supabase\/(?:migrations|functions|config\.toml)/ },
  { label: 'Firebase', cat: 'databases', deps: /^firebase(?:-admin)?$|^firebase-functions$|^firebase-admin$/, paths: /firebase\.json$|firestore\.rules$|\.rules$/ },
  { label: 'PostgreSQL', cat: 'databases', deps: /^(?:pg|postgres|psycopg2?(?:-binary)?|psycopg|asyncpg|@neondatabase\/serverless|@vercel\/postgres)$/ },
  { label: 'MySQL', cat: 'databases', deps: /^(?:mysql2?|pymysql|mysqlclient|mysql-connector-python)$/ },
  { label: 'MongoDB', cat: 'databases', deps: /^(?:mongodb|mongoose|pymongo|motor)$/ },
  { label: 'SQLite', cat: 'databases', deps: /^(?:sqlite3|better-sqlite3|@libsql\/client)$/, code: /\bimport\s+sqlite3\b/ },
  { label: 'Redis', cat: 'databases', deps: /^(?:redis|ioredis|@upstash\/redis)$/ },
  { label: 'Prisma', cat: 'databases', deps: /^(?:prisma|@prisma\/client)$/, paths: /\.prisma$/ },
  { label: 'Drizzle', cat: 'databases', deps: /^drizzle-orm$/ },
  { label: 'SQLAlchemy', cat: 'databases', deps: /^sqlalchemy$/ },
  { label: 'Convex', cat: 'databases', deps: /^convex$/ },
  // auth
  { label: 'NextAuth / Auth.js', cat: 'auth', deps: /^(?:next-auth|@auth\/core)$/ },
  { label: 'Clerk', cat: 'auth', deps: /^@clerk\// },
  { label: 'Supabase Auth', cat: 'auth', code: /supabase\.auth\./ },
  { label: 'Firebase Auth', cat: 'auth', deps: /^firebase$/, code: /getAuth\(|firebase\/auth/ },
  { label: 'Passport', cat: 'auth', deps: /^passport/ },
  { label: 'Lucia / Better Auth', cat: 'auth', deps: /^(?:lucia|better-auth)$/ },
  { label: 'JWT (jsonwebtoken / jose / PyJWT)', cat: 'auth', deps: /^(?:jsonwebtoken|jose|pyjwt|python-jose|djangorestframework-simplejwt|flask-jwt-extended)$/ },
  { label: 'Auth0', cat: 'auth', deps: /^@auth0\/|^auth0/ },
  { label: 'Flask-Login', cat: 'auth', deps: /^flask-login$/ },
  // AI
  { label: 'OpenAI', cat: 'ai', deps: /^openai$/, code: /api\.openai\.com/ },
  { label: 'Anthropic', cat: 'ai', deps: /^@anthropic-ai\/sdk$|^anthropic$/ },
  { label: 'Google Gemini', cat: 'ai', deps: /^@google\/(?:generative-ai|genai)$|^google-generativeai$|^google-genai$/ },
  { label: 'Vercel AI SDK', cat: 'ai', deps: /^ai$|^@ai-sdk\// },
  { label: 'LangChain', cat: 'ai', deps: /^langchain|^@langchain\// },
  { label: 'LlamaIndex', cat: 'ai', deps: /^llama-index|^llamaindex$/ },
  { label: 'Groq / Mistral / Replicate', cat: 'ai', deps: /^(?:groq-sdk|groq|@mistralai\/mistralai|mistralai|replicate)$/ },
  // payments
  { label: 'Stripe', cat: 'payments', deps: /^(?:stripe|@stripe\/stripe-js)$/ },
  { label: 'PayPal', cat: 'payments', deps: /paypal/ },
  { label: 'Lemon Squeezy / Paddle / Razorpay', cat: 'payments', deps: /lemonsqueezy|paddle|razorpay/ },
  // hosting / infra
  { label: 'Vercel', cat: 'hosting', paths: /(?:^|\/)vercel\.json$/ },
  { label: 'Netlify', cat: 'hosting', paths: /(?:^|\/)netlify\.toml$/ },
  { label: 'Docker', cat: 'hosting', paths: /(?:^|\/)Dockerfile(?:\.[\w-]+)?$|docker-compose\.ya?ml$|compose\.ya?ml$/ },
  { label: 'Kubernetes / Helm', cat: 'hosting', paths: /(?:^|\/)(?:k8s|kubernetes|helm|charts?)\/|Chart\.yaml$/ },
  { label: 'Terraform', cat: 'hosting', paths: /\.tf$/ },
  { label: 'GitHub Actions', cat: 'hosting', paths: /^\.github\/workflows\/.+\.ya?ml$/ },
  { label: 'Cloudflare Workers', cat: 'hosting', paths: /(?:^|\/)wrangler\.toml$/ },
  { label: 'Render / Railway / Fly.io / Heroku', cat: 'hosting', paths: /(?:^|\/)(?:render\.yaml|railway\.json|fly\.toml|Procfile)$/ },
  { label: 'AWS (SAM / Serverless / CDK)', cat: 'hosting', paths: /(?:^|\/)(?:serverless\.ya?ml|template\.ya?ml|cdk\.json|samconfig\.toml)$/, deps: /^aws-cdk-lib$|^@aws-sdk\// },
  { label: 'Firebase Hosting / Functions', cat: 'hosting', paths: /(?:^|\/)firebase\.json$/ },
  { label: 'Nginx', cat: 'hosting', paths: /nginx\.conf$|(?:^|\/)nginx\// },
  // mobile
  { label: 'React Native', cat: 'mobile', deps: /^react-native$/ },
  { label: 'Expo', cat: 'mobile', deps: /^expo$/, paths: /(?:^|\/)eas\.json$/ },
  { label: 'Capacitor / Ionic', cat: 'mobile', deps: /^@capacitor\/core$|^@ionic\//, paths: /capacitor\.config\./ },
  { label: 'Flutter', cat: 'mobile', paths: /(?:^|\/)pubspec\.yaml$|\.dart$/ },
  { label: 'Android (native)', cat: 'mobile', paths: /AndroidManifest\.xml$|\.gradle(?:\.kts)?$/ },
  { label: 'iOS (native)', cat: 'mobile', paths: /Info\.plist$|\.xcodeproj\/|Podfile$|\.swift$/ },
];

const PACKAGE_MANAGERS: [RegExp, string][] = [
  [/(?:^|\/)package-lock\.json$/, 'npm'],
  [/(?:^|\/)yarn\.lock$/, 'Yarn'],
  [/(?:^|\/)pnpm-lock\.yaml$/, 'pnpm'],
  [/(?:^|\/)bun\.lockb?$/, 'Bun'],
  [/(?:^|\/)requirements[^/]*\.txt$/, 'pip'],
  [/(?:^|\/)poetry\.lock$/, 'Poetry'],
  [/(?:^|\/)Pipfile$/, 'Pipenv'],
  [/(?:^|\/)uv\.lock$/, 'uv'],
  [/(?:^|\/)go\.mod$/, 'Go modules'],
  [/(?:^|\/)Gemfile$/, 'Bundler'],
  [/(?:^|\/)composer\.json$/, 'Composer'],
  [/(?:^|\/)Cargo\.toml$/, 'Cargo'],
  [/(?:^|\/)pubspec\.yaml$/, 'pub'],
];

const LANGUAGE_BY_EXT: [RegExp, string][] = [
  [/\.(?:ts|tsx|mts|cts)$/, 'TypeScript'],
  [/\.(?:js|jsx|mjs|cjs)$/, 'JavaScript'],
  [/\.(?:vue|svelte|astro)$/, 'Vue / Svelte / Astro'],
  [/\.pyw?$/, 'Python'],
  [/\.go$/, 'Go'],
  [/\.rb$/, 'Ruby'],
  [/\.php$/, 'PHP'],
  [/\.(?:java|kt|kts|scala|groovy)$/, 'Java / Kotlin'],
  [/\.(?:swift|m|mm)$/, 'Swift / Objective-C'],
  [/\.dart$/, 'Dart'],
  [/\.(?:cs|fs|vb)$/, 'C# / .NET'],
  [/\.rs$/, 'Rust'],
  [/\.(?:sh|bash|zsh|ps1|bat|cmd)$/, 'Shell'],
  [/\.sql$/, 'SQL'],
  [/\.(?:tf|hcl|bicep)$/, 'Terraform / HCL'],
];

/** Detect the stack from dependency manifests, file paths and a light scan of code. */
export function detectStack(files: AnalyzedFile[], allPaths: string[]): StackInfo {
  const info: StackInfo = { languages: [], frameworks: [], databases: [], auth: [], ai: [], payments: [], hosting: [], mobile: [], packageManagers: [] };
  const depNames = new Set(allDependencies(files).map((d) => d.name.toLowerCase()));
  const add = (cat: Category, label: string) => {
    if (!info[cat].includes(label)) info[cat].push(label);
  };

  const langs = new Map<string, number>();
  for (const p of allPaths) {
    if (/(?:^|\/)(?:node_modules|\.git|dist|build|\.next|venv|\.venv|vendor|Pods)\//.test(p)) continue;
    const lang = LANGUAGE_BY_EXT.find(([re]) => re.test(p))?.[1];
    if (lang) langs.set(lang, (langs.get(lang) ?? 0) + 1);
    for (const [re, pm] of PACKAGE_MANAGERS) if (re.test(p) && !info.packageManagers.includes(pm)) info.packageManagers.push(pm);
  }
  info.languages = [...langs.entries()].map(([name, n]) => ({ name, files: n })).sort((a, b) => b.files - a.files);

  const codeFiles = files.filter((f) => f.kind === 'js' || f.kind === 'py' || f.kind === 'source');
  for (const s of SIGNALS) {
    let hit = false;
    if (s.deps) for (const d of depNames) if (s.deps.test(d)) hit = true;
    if (!hit && s.paths) hit = allPaths.some((p) => s.paths!.test(p) && !/(?:^|\/)node_modules\//.test(p));
    if (!hit && s.code) hit = codeFiles.some((f) => s.code!.test(f.code));
    if (hit) add(s.cat, s.label);
  }
  return info;
}

/** Short one-line description used in reports, e.g. "TypeScript, Python · Next.js, FastAPI · Supabase". */
export function stackSummary(s: StackInfo): string {
  const parts = [s.languages.slice(0, 3).map((l) => l.name).join(', '), s.frameworks.slice(0, 4).join(', '), s.databases.slice(0, 3).join(', ')].filter(Boolean);
  return parts.join(' · ') || 'Not detected';
}
