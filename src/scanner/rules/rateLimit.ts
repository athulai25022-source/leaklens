import { callArgs, lineAt } from '../lex';
import type { AnalyzedFile, FindingContent, Rule, RuleHit, ScanContext, Severity } from '../types';
import { endpointsOf, matchPath, type Endpoint } from './endpoints';
import { dedupe, matchAll, perScan } from './util';

/** Any reference to throttling / limiting (Node + Python ecosystems). */
export const LIMITER =
  /rate[-_ ]?limit|ratelimit|RateLimiter|\blimiter\b|Limiter\b|slowDown|slow-down|express-brute|ExpressBrute|bruteforce|brute-force|throttl|lockout|lock_?until|locked_?until|login_?attempts|loginAttempts|failed_?attempts|failedAttempts|failedLogins|max_?attempts|maxAttempts|rate-limiter-flexible|@upstash\/ratelimit|@fastify\/rate-limit|hono-rate-limiter|flask_limiter|slowapi|@limits?\(|django_ratelimit|@ratelimit|throttle_classes|UserRateThrottle|AnonRateThrottle|fastapi_limiter|django-axes|\baxes\b/i;

/** A limiter applied to the whole app / router. */
const GLOBAL_LIMITER =
  /\.use\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?(?:\w*(?:[lL]imit|[tT]hrottl|slowDown)\w*)\s*[,)(]|Limiter\(\s*(?:app\b|get_remote_address|key_func)[^)]*\)|default_limits|SlowAPIMiddleware|DEFAULT_THROTTLE_CLASSES|app\.state\.limiter|Ratelimit\s*\(\s*\{/;

const AI_CALL =
  /chat\.completions\.create|responses\.create|messages\.create\(\s*\{[^}]*model|\bgenerateText\s*\(|\bstreamText\s*\(|\bgenerateObject\s*\(|\bstreamObject\s*\(|generateContent\s*\(|new\s+(?:OpenAI|Anthropic|Groq|GoogleGenerativeAI)\s*\(|openai\.|anthropic\.|ChatOpenAI|ChatAnthropic|replicate\.run|client\.chat\.complete|ollama\.chat|completions\.create/;
const MAIL_CALL = /sendgrid|resend\.emails\.send|\bnodemailer\b|sendMail\s*\(|transporter\.send|twilio|\.messages\.create\(\s*\{[^}]*\bto\b|postmark|mailgun|ses\.send|SendEmailCommand|send_mail\s*\(|EmailMessage|smtplib|mail\.send\(/;
const UPLOAD_CALL = /\bmulter\b|formidable|busboy|request\.files|UploadFile|req\.files?\b|upload\.(?:single|array|fields)\(|formData\(\)/;
const PAY_CALL = /stripe\.(?:charges|paymentIntents|checkout\.sessions|subscriptions)\.create|stripe\.(?:PaymentIntent|Charge|checkout\.Session)\.create|paypal|razorpay|lemonsqueezy/i;

interface Category {
  kind: string;
  severity: Severity;
  path?: RegExp;
  body?: RegExp;
  methods: 'write' | 'all';
  label: string;
}

const CATEGORIES: Category[] = [
  { kind: 'auth-no-limit', severity: 'high', methods: 'write', label: 'login / authentication', path: /\/(?:log-?in|sign-?in|signin|authenticate|auth\/token|token|sessions|otp|verify-?(?:otp|code)|2fa|mfa|totp|passcode)(?:\/|$|\?|\.|-)/ },
  { kind: 'payment-no-limit', severity: 'high', methods: 'write', label: 'payment / checkout', path: /\/(?:checkout|payments?|charge|pay|donate|purchase)(?:\/|$|-)/, body: PAY_CALL },
  { kind: 'ai-no-limit', severity: 'high', methods: 'all', label: 'AI / LLM', path: /\/(?:chat|completions?|generate|ai|llm|prompt|assistant|gpt|summari[sz]e|embed(?:dings?)?|ask)(?:\/|$|-)/, body: AI_CALL },
  { kind: 'account-no-limit', severity: 'medium', methods: 'write', label: 'account recovery / sign-up', path: /\/(?:register|sign-?up|signup|forgot|reset|password|magic-?link|resend|verify-?email|confirm(?:-email)?|invite)(?:\/|$|-)/ },
  { kind: 'messaging-no-limit', severity: 'medium', methods: 'write', label: 'email / SMS sending', path: /\/(?:contact|send-?(?:email|mail|sms|message)|sms|newsletter|feedback|notify|waitlist|subscribe)(?:\/|$|-)/, body: MAIL_CALL },
  { kind: 'upload-no-limit', severity: 'medium', methods: 'write', label: 'file upload', path: /\/uploads?(?:\/|$|-)/, body: UPLOAD_CALL },
];

const NOT_SENSITIVE = /\/(?:log-?out|sign-?out|health|status|webhooks?|refresh(?:-?token)?|after|success|done|callback)(?:\/|$)/;

const common = (label: string, risk: string, abuse: string[]): Omit<FindingContent, 'title'> => ({
  why: `This ${label} endpoint has no rate limiting visible in the scanned files. ${risk} Limits may still exist outside the code (API gateway, hosting platform, or a global middleware not included in the upload).`,
  attackScenario: abuse,
  fix: [
    'Add a per-route limit keyed by client IP and, where possible, by user/account (Node: express-rate-limit, rate-limiter-flexible or @upstash/ratelimit; Python: Flask-Limiter, slowapi, django-ratelimit or DRF throttles).',
    'Return HTTP 429 with a Retry-After header when the limit is exceeded.',
    'Keep any global limiter, but give this route a stricter limit of its own.',
    'For serverless (Vercel, Supabase Edge, Firebase), use a shared store such as Redis/Upstash, because in-memory counters reset per instance.',
  ],
  secureBehaviour:
    'Repeated requests from the same client or for the same account beyond a small threshold get HTTP 429 until the window passes. Normal use is unaffected.',
  test:
    'Add an integration test that sends requests to this endpoint in a loop and asserts that requests within the limit behave as before and the first request over the limit returns HTTP 429.',
  verifyHint:
    'Check for limits applied elsewhere: app-wide middleware, a reverse proxy/API gateway, Next.js middleware, or hosting rules (Vercel/Cloudflare). A loose global limit (e.g. 100/min) is not enough for login or AI routes.',
  references: [
    { id: 'CWE-770', label: 'Allocation of Resources Without Limits or Throttling' },
    { id: 'OWASP API4:2023', label: 'Unrestricted Resource Consumption' },
  ],
});

export const rateLimitRule: Rule = {
  id: 'LL-RATE-002',
  name: 'Missing rate limiting on sensitive or costly endpoints',
  summary:
    'Login, OTP, password reset, sign-up, payment, AI, email/SMS and upload endpoints with no visible rate limit; uploads and request bodies without size limits.',
  appliesTo: ['js', 'py'],
  kinds: {
    'auth-no-limit': {
      title: 'Login / auth endpoint with no visible rate limiting',
      ...common('login / authentication', 'Attackers can try unlimited passwords, leaked email/password pairs or one-time codes until one works.', [
        'An automated client sends many login or code-verification attempts, using common passwords or credentials leaked from other sites.',
        'Every request is processed with no slowdown, limit or lockout.',
        'Accounts with weak or reused passwords are taken over, or a short one-time code is guessed.',
      ]),
      references: [
        { id: 'CWE-307', label: 'Improper Restriction of Excessive Authentication Attempts' },
        { id: 'OWASP API4:2023', label: 'Unrestricted Resource Consumption' },
      ],
    },
    'payment-no-limit': {
      title: 'Payment / checkout endpoint with no visible rate limiting',
      ...common('payment', 'Attackers use unprotected payment endpoints to test stolen card numbers ("card testing"), which leads to fraud, chargebacks and payment-provider bans.', [
        'An attacker scripts many small payment attempts against this endpoint using stolen card numbers.',
        'Each attempt reaches the payment provider without any limit.',
        'They learn which cards work, and you receive disputes, fees and possibly an account suspension.',
      ]),
    },
    'ai-no-limit': {
      title: 'AI / LLM endpoint with no visible rate limiting',
      ...common('AI', 'Each request costs you money at the AI provider. Without limits, one script can burn through your credits in minutes ("denial of wallet") or use your app as a free AI proxy.', [
        'Someone finds this endpoint in your frontend code.',
        'They call it from a script thousands of times, or with very large prompts.',
        'Your AI bill spikes or your provider quota is exhausted, taking the feature down for real users.',
      ]),
      fix: [
        'Require a signed-in user for this endpoint, then rate-limit per user and per IP (e.g. @upstash/ratelimit, express-rate-limit, slowapi).',
        'Cap input size (characters/tokens) and set max_tokens on the provider call.',
        'Set a monthly budget / usage limit in the AI provider dashboard as a safety net.',
        'Return HTTP 429 with Retry-After when the limit is exceeded.',
      ],
    },
    'account-no-limit': {
      title: 'Sign-up / password-reset endpoint with no visible rate limiting',
      ...common('account', 'Attackers can mass-create fake accounts, flood users with reset emails, or enumerate which emails are registered.', [
        'A script calls this endpoint repeatedly with many email addresses.',
        'Nothing slows it down, so it creates spam accounts or triggers a flood of emails.',
        'Your email reputation drops, users are harassed, or attackers learn which emails have accounts.',
      ]),
    },
    'messaging-no-limit': {
      title: 'Email / SMS sending endpoint with no visible rate limiting',
      ...common('messaging', 'Each request sends an email or SMS at your expense. Without limits, attackers can use it as a spam relay or run up SMS costs ("SMS pumping").', [
        'A script submits this form or endpoint over and over.',
        'Each request makes your provider send a message.',
        'Your sending domain gets blocklisted or you are billed for large SMS volumes.',
      ]),
    },
    'upload-no-limit': {
      title: 'Upload endpoint with no visible rate limiting',
      ...common('upload', 'Unlimited uploads let attackers fill your storage, run up costs, or exhaust server resources.', [
        'A script uploads many large files to this endpoint.',
        'Nothing limits the number of uploads.',
        'Storage costs grow and the server or bucket fills up, causing outages.',
      ]),
    },
    'upload-no-size-limit': {
      title: 'File upload without a size limit',
      ...common('upload', 'The upload middleware has no file size or count limit, so one request can be very large and exhaust memory or disk.', [
        'An attacker sends a very large file (or many files) in one request.',
        'The server buffers or writes all of it.',
        'Memory or disk runs out and the app slows down or crashes for everyone.',
      ]),
      fix: [
        'Set explicit limits (Node multer: limits: { fileSize, files }; Flask: MAX_CONTENT_LENGTH; FastAPI: check size while streaming).',
        'Accept only the file types you need and validate them on the server.',
      ],
      secureBehaviour: 'Uploads larger than the configured limit are rejected with HTTP 413 before being stored.',
      test: 'Add a test that uploads a file just over the limit and asserts HTTP 413 (or the framework error) and that nothing is stored.',
    },
    'large-body-limit': {
      title: 'Very large request body limit',
      ...common('API', 'The JSON/form body parser accepts very large bodies, so a few requests can use a lot of memory and CPU.', [
        'An attacker sends many requests with very large JSON bodies.',
        'The server parses each one fully into memory.',
        'Memory and CPU are exhausted and the app becomes unresponsive.',
      ]),
      fix: ['Lower the body size limit to what the API really needs (often 100kb–1mb), and raise it only on the specific routes that need more.'],
      secureBehaviour: 'Requests with bodies larger than needed are rejected with HTTP 413.',
      test: 'Add a test that posts a body just over the new limit and asserts HTTP 413.',
    },
  },

  run(file: AnalyzedFile, ctx: ScanContext): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;

    // Project-wide limiter references (computed once per scan).
    const globalLimiterFile = perScan(ctx, 'globalLimiter', () =>
      ctx.files.find((f) => (f.kind === 'js' || f.kind === 'py') && GLOBAL_LIMITER.test(f.code) && LIMITER.test(f.code))?.path ?? null,
    );
    const anyLimiterFile = perScan(ctx, 'anyLimiter', () => ctx.files.find((f) => (f.kind === 'js' || f.kind === 'py') && LIMITER.test(f.code))?.path ?? null);
    const fileHasGlobal = GLOBAL_LIMITER.test(code) && LIMITER.test(code);
    const fileHasLimiter = LIMITER.test(code);

    const categorize = (e: Endpoint): Category | undefined => {
      const p = matchPath(e.path);
      if (NOT_SENSITIVE.test(p)) return undefined;
      const write = e.method === 'any' || ['post', 'put', 'patch', 'all'].includes(e.method);
      for (const c of CATEGORIES) {
        if (c.methods === 'write' && !write) continue;
        if ((c.path && c.path.test(p)) || (c.body && c.body.test(e.body))) return c;
      }
      return undefined;
    };

    for (const e of endpointsOf(file)) {
      const c = categorize(e);
      if (!c) continue;
      if (LIMITER.test(e.guards) || LIMITER.test(e.body)) continue; // limiter attached to this route
      let confidence: RuleHit['confidence'] = 'medium';
      let note = ' No rate limiting was found in the scanned files.';
      if (fileHasGlobal || globalLimiterFile) {
        confidence = 'low';
        note = ` A global rate limiter appears in ${fileHasGlobal ? 'this file' : globalLimiterFile}; check it also covers this route with a strict enough limit.`;
      } else if (fileHasLimiter) {
        confidence = 'low';
        note = ' A limiter is defined in this file but is not visibly attached to this route.';
      } else if (anyLimiterFile) {
        confidence = 'low';
        note = ` Rate-limiting code exists in ${anyLimiterFile} but is not visibly applied here.`;
      }
      hits.push({
        kind: c.kind,
        line: e.line,
        severity: c.severity,
        confidence,
        detail: `${e.method === 'any' ? 'Handler' : e.method.toUpperCase()} ${e.path} (${e.framework}) looks like ${/^[aeiou]/i.test(c.label) ? "an" : "a"} ${c.label} endpoint.${note}`,
      });
    }

    // Upload size limits
    if (file.kind === 'js') {
      for (const m of matchAll(/\bmulter\s*\(/g, code)) {
        const args = callArgs(file, m.index + m[0].length - 1) ?? '';
        if (/\blimits\s*:/.test(args)) continue;
        hits.push({ kind: 'upload-no-size-limit', line: lineAt(file, m.index), severity: 'medium', confidence: 'high', detail: 'multer() is configured without limits (fileSize / files).' });
      }
      for (const m of matchAll(/\b(?:express|bodyParser)\s*\.\s*(?:json|urlencoded|raw|text)\s*\(\s*\{[^}]*limit\s*:\s*['"`]?(\d+)\s*(mb|gb)/gi, code)) {
        const mb = Number(m[1]) * (m[2].toLowerCase() === 'gb' ? 1024 : 1);
        if (mb < 10) continue;
        hits.push({ kind: 'large-body-limit', line: lineAt(file, m.index), severity: 'low', confidence: 'high', detail: `The request body limit is ${m[1]}${m[2]}.` });
      }
    } else {
      const usesFiles = /request\.files/.exec(code);
      if (usesFiles && /\bflask\b/i.test(code)) {
        const hasMax = perScan(ctx, 'flaskMaxContent', () => ctx.files.some((f) => /MAX_CONTENT_LENGTH/.test(f.code)));
        if (!hasMax) hits.push({ kind: 'upload-no-size-limit', line: lineAt(file, usesFiles.index), severity: 'medium', confidence: 'medium', detail: 'Flask handles uploads (request.files) but MAX_CONTENT_LENGTH was not found in the scanned files.' });
      }
    }
    return dedupe(hits);
  },
};
