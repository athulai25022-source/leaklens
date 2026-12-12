import { callArgs, lineAt, literalAtOrAfter } from '../lex';
import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { dedupe, hit, matchAll } from './util';

const SENSITIVE_COOKIE = /sess|token|auth|jwt|sid\b|refresh|remember|login|user_?id|access/i;

export const insecureConfigRule: Rule = {
  id: 'LL-CONFIG-006',
  name: 'CORS and security misconfiguration',
  summary: 'Permissive CORS (Express, Next.js, Flask, FastAPI, Django), cookies without HttpOnly/Secure, debug mode, stack traces in responses, disabled TLS verification, CSRF exemptions and unsafe framework settings.',
  appliesTo: ['js', 'py', 'json', 'env', 'config'],
  kinds: {
    'cors-open': {
      title: 'CORS allows any origin',
      why:
        'This CORS setting lets any website make requests to this API from a visitor\'s browser and read the responses. That is fine for truly public data, but for APIs that return user data it lets other sites pull that data through your users\' browsers.',
      attackScenario: [
        'A user who is signed in to your app visits another, malicious website.',
        'That website calls your API from the user\'s browser; the open CORS policy allows it to read the responses.',
        'Data available to that user can be collected by the other website.',
      ],
      fix: [
        'Set origin to an explicit allow-list of your own frontend URLs (e.g. from an environment variable).',
        'Never combine a wildcard or reflected origin with credentials: true.',
        'Only allow the methods and headers you actually use.',
      ],
      secureBehaviour: 'Only your own frontend origins are allowed. Requests from other origins do not receive Access-Control-Allow-Origin for them.',
      test: 'Add a test that sends a request with Origin: https://unknown.example and asserts the response does not include an Access-Control-Allow-Origin header allowing it, while your real frontend origin is still allowed.',
      verifyHint: 'Check whether this API serves only public, non-user-specific data (then open CORS can be intentional) and whether it uses cookies or Authorization headers.',
      references: [
        { id: 'CWE-942', label: 'Permissive Cross-domain Policy' },
        { id: 'OWASP A05:2021', label: 'Security Misconfiguration' },
      ],
    },
    'cookie-insecure': {
      title: 'Session or auth cookie missing HttpOnly/Secure',
      why:
        'This cookie looks like it holds a session or auth token, but it is not clearly marked HttpOnly and Secure. Without HttpOnly, any script on the page (including injected script) can read it. Without Secure, it can be sent over unencrypted HTTP.',
      attackScenario: [
        'An attacker finds a way to run script on the page (for example an XSS bug) or observes unencrypted traffic.',
        'The session cookie is readable by that script or visible on the network.',
        'The attacker reuses the cookie to act as the signed-in user.',
      ],
      fix: [
        'Set httpOnly: true and secure: true (secure can depend on production mode) on session/auth cookies.',
        'Set sameSite: "lax" or "strict" unless cross-site use is required.',
        'Do not store auth tokens in document.cookie from client-side code.',
      ],
      secureBehaviour: 'Session and auth cookies are sent with HttpOnly, Secure and SameSite attributes in production.',
      test: 'Add a test that performs the action that sets this cookie and asserts the Set-Cookie header includes HttpOnly, Secure (in production config) and SameSite.',
      verifyHint: 'Check whether this cookie actually carries a session/auth value and whether secure is set elsewhere (e.g. a shared cookie options object).',
      references: [
        { id: 'CWE-1004', label: 'Sensitive Cookie Without HttpOnly Flag' },
        { id: 'CWE-614', label: 'Sensitive Cookie Without Secure Attribute' },
      ],
    },
    'debug-mode': {
      title: 'Debug mode or detailed errors may be enabled',
      why:
        'Debug settings and detailed error output can reveal stack traces, file paths, library versions or configuration to anyone who triggers an error, which helps attackers find other weaknesses.',
      attackScenario: [
        'Someone sends unusual requests to trigger errors.',
        'The app responds with stack traces or debug details.',
        'They use the revealed internals to plan further attacks.',
      ],
      fix: [
        'Turn debug flags off in production (drive them from NODE_ENV or an environment variable defaulting to off).',
        'Return generic error messages to clients and log details on the server only.',
      ],
      secureBehaviour: 'In production, errors return a generic message and an ID; stack traces and debug output only go to server logs.',
      test: 'Add a test that triggers an error in production mode and asserts the response body contains no stack trace or internal file paths.',
      verifyHint: 'Check whether this setting is only used in local development or test environments.',
      references: [
        { id: 'CWE-489', label: 'Active Debug Code' },
        { id: 'CWE-209', label: 'Information Exposure Through an Error Message' },
      ],
    },
    'tls-disabled': {
      title: 'TLS certificate verification disabled',
      why: 'Turning off certificate verification means the app will trust any server claiming to be the one it is calling, so traffic (including credentials) can be intercepted on the network.',
      attackScenario: [
        'An attacker positions themselves on the network path between your server and an external service.',
        'They present their own certificate, which the app accepts because verification is off.',
        'They read or change the data, including any credentials sent.',
      ],
      fix: ['Remove rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0. If a private CA is used, configure it with the ca option instead.'],
      secureBehaviour: 'Outbound TLS connections verify certificates, using a custom CA only where required.',
      test: 'Add a test or config check asserting rejectUnauthorized is not false and NODE_TLS_REJECT_UNAUTHORIZED is not set to 0.',
      verifyHint: 'Check whether this only runs in local development against a self-signed certificate.',
      references: [{ id: 'CWE-295', label: 'Improper Certificate Validation' }],
    },
    'csrf-disabled': {
      title: 'CSRF protection disabled',
      why: 'CSRF protection stops other websites from making a signed-in user\'s browser submit actions to your app. This view or app turns it off, so a malicious page could trigger state-changing actions as the user.',
      attackScenario: [
        'A signed-in user visits a malicious page.',
        'That page silently submits a form or request to this endpoint using the user\'s cookies.',
        'The action (change email, transfer, delete) runs as the user.',
      ],
      fix: [
        'Remove the exemption, and send the CSRF token from your frontend.',
        'Exempt only webhook endpoints that verify a signature, and only those.',
        'Use SameSite=Lax/Strict session cookies as extra protection.',
      ],
      secureBehaviour: 'State-changing requests without a valid CSRF token (or from other origins) are rejected with 403.',
      test: 'Add a test that sends a POST to this endpoint with a valid session cookie but no CSRF token and asserts 403.',
      verifyHint: 'Check whether this is a webhook with signature verification, or an API that authenticates only with Authorization headers (not cookies), where CSRF does not apply.',
      references: [{ id: 'CWE-352', label: 'Cross-Site Request Forgery' }],
    },
    'insecure-setting': {
      title: 'Insecure framework setting',
      why: 'This framework setting weakens a built-in protection (allowed hosts, secure cookies, HTTPS, or similar). Defaults are usually safe; turning them off is often a leftover from local development.',
      attackScenario: [
        'The app is deployed with the development setting still active.',
        'An attacker uses the weakened protection, for example sending requests with a forged Host header or intercepting cookies over HTTP.',
        'This enables password-reset poisoning, session theft or similar attacks.',
      ],
      fix: ['Set the production-safe value, driven by an environment variable that defaults to the safe option.'],
      secureBehaviour: 'Production settings use the secure values: explicit allowed hosts, secure/HttpOnly cookies and HTTPS.',
      test: 'Add a settings test (or a deployment check such as `python manage.py check --deploy`) that fails if the insecure value is active in production.',
      verifyHint: 'Check whether this settings file is only for local development.',
      references: [{ id: 'OWASP A05:2021', label: 'Security Misconfiguration' }],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    if (file.kind === 'py') return runPython(file);
    if (file.kind === 'config') return runConfigFile(file);
    const hits: RuleHit[] = [];

    if (file.kind === 'env') {
      for (const m of matchAll(/^[ \t]*(?:export[ \t]+)?((?:\w+_)?DEBUG)[ \t]*=[ \t]*["']?(true|1|yes|on|\*)["']?[ \t]*$/gim, file.content)) {
        hits.push(hit(file, m.index, { kind: 'debug-mode', severity: /prod/i.test(file.path) ? 'medium' : 'low', confidence: 'medium', detail: `${m[1]} is enabled in ${file.path}.` }));
      }
      for (const m of matchAll(/^[ \t]*NODE_TLS_REJECT_UNAUTHORIZED[ \t]*=[ \t]*["']?0/gm, file.content)) {
        hits.push(hit(file, m.index, { kind: 'tls-disabled', severity: 'high', confidence: 'high', detail: 'NODE_TLS_REJECT_UNAUTHORIZED=0 disables certificate checks for the whole process.' }));
      }
      return hits;
    }

    if (file.kind === 'json') {
      for (const m of matchAll(/"(debug|DEBUG|debugMode)"\s*:\s*true/g, file.content)) {
        hits.push(hit(file, m.index, { kind: 'debug-mode', severity: 'low', confidence: 'low', detail: `"${m[1]}": true is set in ${file.path}.` }));
      }
      // vercel.json / netlify / firebase.json headers
      for (const m of matchAll(/"key"\s*:\s*"Access-Control-Allow-Origin"\s*,\s*"value"\s*:\s*"\*"/gi, file.content)) {
        hits.push(hit(file, m.index, { kind: 'cors-open', severity: 'medium', confidence: 'medium', detail: 'A hosting config sets Access-Control-Allow-Origin: * for responses.' }));
      }
      return dedupe(hits);
    }

    const code = file.code;

    // CORS
    for (const m of matchAll(/\bcors\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const args = callArgs(file, open);
      if (args === null) continue;
      if (args.trim() === '') {
        hits.push(hit(file, m.index, { kind: 'cors-open', severity: 'medium', confidence: 'high', detail: 'cors() is used with no options, which allows requests from any origin.' }));
        continue;
      }
      const wildcard = /\borigin\s*:\s*(?:(["'`])\*\1|true)/.test(args);
      const creds = /\bcredentials\s*:\s*true/.test(args);
      if (wildcard) {
        hits.push(hit(file, m.index, {
          kind: 'cors-open',
          severity: creds ? 'high' : 'medium',
          confidence: 'high',
          detail: creds ? 'CORS allows any origin (or reflects it) and also allows credentials.' : 'CORS origin is set to allow any origin.',
        }));
      }
    }
    for (const m of matchAll(/\.(?:setHeader|header|set|append)\s*\(\s*(["'])Access-Control-Allow-Origin\1\s*,\s*/gi, code)) {
      const after = code.slice(m.index + m[0].length, m.index + m[0].length + 80);
      if (/^(["'`])\*\1/.test(after)) {
        hits.push(hit(file, m.index, { kind: 'cors-open', severity: 'medium', confidence: 'high', detail: 'Access-Control-Allow-Origin is set to *.' }));
      } else if (/^req(?:uest)?\.headers?(?:\.origin|\[["']origin["']\]|\(["']origin["']\))/.test(after)) {
        hits.push(hit(file, m.index, { kind: 'cors-open', severity: 'high', confidence: 'medium', detail: 'Access-Control-Allow-Origin reflects the request Origin header without a visible allow-list check.' }));
      }
    }

    // Cookies: res.cookie(name, value, options)
    for (const m of matchAll(/\b(?:res|reply|response)\s*\.\s*(?:cookie|setCookie)\s*\(|\b(?:ctx\.cookies|cookies\(\))\s*\.\s*set\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const nameLit = literalAtOrAfter(file, open + 1);
      if (!nameLit || !SENSITIVE_COOKIE.test(nameLit.value)) continue;
      const args = callArgs(file, open) ?? '';
      const problems: string[] = [];
      if (/httpOnly\s*:\s*false/i.test(args)) problems.push('httpOnly is false');
      else if (!/httpOnly/i.test(args) && !/\.\.\.\w|cookieOptions|COOKIE_OPTIONS|options\b/.test(args)) problems.push('httpOnly is not set');
      if (/secure\s*:\s*false/.test(args)) problems.push('secure is false');
      else if (!/secure/.test(args) && !/\.\.\.\w|cookieOptions|COOKIE_OPTIONS|options\b/.test(args)) problems.push('secure is not set');
      if (problems.length === 0) continue;
      hits.push(hit(file, m.index, {
        kind: 'cookie-insecure',
        severity: problems.some((p) => p.startsWith('httpOnly')) ? 'medium' : 'low',
        confidence: 'medium',
        detail: `Cookie "${nameLit.value}" is set where ${problems.join(' and ')}.`,
      }));
    }
    // express-session / cookie-session
    for (const m of matchAll(/\b(?:session|cookieSession)\s*\(\s*\{/g, code)) {
      const args = callArgs(file, m.index + m[0].indexOf('(')) ?? '';
      const problems: string[] = [];
      if (/httpOnly\s*:\s*false/.test(args)) problems.push('httpOnly is false');
      if (/secure\s*:\s*false/.test(args)) problems.push('secure is false');
      if (problems.length === 0) continue;
      hits.push(hit(file, m.index, { kind: 'cookie-insecure', severity: 'medium', confidence: 'high', detail: `Session cookie configuration has ${problems.join(' and ')}.` }));
    }
    // client-side auth token cookies
    for (const m of matchAll(/document\.cookie\s*=\s*/g, code)) {
      const rest = code.slice(m.index, code.indexOf('\n', m.index) === -1 ? undefined : code.indexOf('\n', m.index));
      if (!/token|jwt|sess|auth/i.test(rest)) continue;
      hits.push(hit(file, m.index, { kind: 'cookie-insecure', severity: 'medium', confidence: 'medium', detail: 'An auth/session value is written to document.cookie from JavaScript, so it cannot be HttpOnly.' }));
    }

    // Debug / error exposure
    for (const m of matchAll(/\bdebug\s*:\s*true\b/g, code)) {
      hits.push(hit(file, m.index, { kind: 'debug-mode', severity: 'low', confidence: 'low', detail: 'A debug: true option is set in code.' }));
    }
    for (const m of matchAll(/\b(?:res|reply|response)\s*\.\s*(?:status\s*\([^)]*\)\s*\.\s*)?(?:send|json)\s*\(/g, code)) {
      const args = callArgs(file, m.index + m[0].length - 1) ?? '';
      if (/\b(?:err|error|e|ex|exception)\s*\.\s*stack\b/.test(args)) {
        hits.push(hit(file, m.index, { kind: 'debug-mode', severity: 'medium', confidence: 'high', detail: 'An error stack trace is sent in the HTTP response.' }));
      }
    }
    for (const m of matchAll(/\b(?:app|server)\.use\s*\(\s*errorhandler\s*\(/g, code)) {
      hits.push(hit(file, m.index, { kind: 'debug-mode', severity: 'medium', confidence: 'medium', detail: 'The errorhandler middleware (development-only) is enabled; check it is not active in production.' }));
    }

    // TLS
    for (const m of matchAll(/\brejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*\]?\s*=\s*["'`]?0/g, code)) {
      hits.push({ kind: 'tls-disabled', line: lineAt(file, m.index), severity: 'high', confidence: 'high', detail: 'TLS certificate verification is turned off.' });
    }
    return dedupe(hits);
  },
};

const isProdish = (path: string) => !/(?:^|\/)(?:tests?|local|dev|development)(?:[_./]|$)|settings\/(?:local|dev|test)/i.test(path);

function runPython(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  const code = file.code;
  const add = (re: RegExp, h: Omit<RuleHit, 'line'>) => {
    for (const m of matchAll(re, code)) hits.push({ ...h, line: lineAt(file, m.index) });
  };
  // CORS
  for (const m of matchAll(/\bCORS\s*\(/g, code)) {
    const args = callArgs(file, m.index + m[0].length - 1) ?? '';
    const anyOrigin = !/origins?\s*=|resources\s*=/.test(args) || /origins?\s*=\s*(?:\[\s*)?["']\*["']/.test(args);
    if (!anyOrigin) continue;
    const creds = /supports_credentials\s*=\s*True/.test(args);
    hits.push({ kind: 'cors-open', line: lineAt(file, m.index), severity: creds ? 'high' : 'medium', confidence: 'high', detail: `Flask-CORS allows any origin${creds ? ' with credentials' : ''}.` });
  }
  for (const m of matchAll(/add_middleware\s*\(\s*CORSMiddleware/g, code)) {
    const args = callArgs(file, code.indexOf('(', m.index)) ?? '';
    if (!/allow_origins\s*=\s*\[\s*["']\*["']|allow_origin_regex\s*=\s*["']\.\*/.test(args)) continue;
    const creds = /allow_credentials\s*=\s*True/.test(args);
    hits.push({ kind: 'cors-open', line: lineAt(file, m.index), severity: creds ? 'high' : 'medium', confidence: 'high', detail: `FastAPI CORSMiddleware allows any origin${creds ? ' with allow_credentials=True' : ''}.` });
  }
  add(/^\s*CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True/gm, { kind: 'cors-open', severity: 'medium', confidence: 'high', detail: 'django-cors-headers is configured to allow all origins.' });
  // Debug
  if (isProdish(file.path)) {
    add(/^\s*DEBUG\s*=\s*True\b/gm, { kind: 'debug-mode', severity: 'medium', confidence: /settings/.test(file.path) ? 'high' : 'medium', detail: 'DEBUG = True shows detailed error pages (settings, code, SQL) to visitors if deployed.' });
    add(/\.run\s*\([^)]*debug\s*=\s*True/g, { kind: 'debug-mode', severity: 'high', confidence: 'high', detail: 'app.run(debug=True) enables the Werkzeug debugger, which allows running code from the browser if reachable.' });
    add(/^\s*ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']/gm, { kind: 'insecure-setting', severity: 'medium', confidence: 'high', title: "ALLOWED_HOSTS = ['*'] accepts any Host header", detail: 'Any Host header is accepted, which enables host-header attacks such as poisoned password-reset links.' });
    add(/^\s*(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|SECURE_SSL_REDIRECT)\s*=\s*False/gm, { kind: 'insecure-setting', severity: 'medium', confidence: 'medium', detail: 'A Django cookie/HTTPS security setting is explicitly turned off.' });
    add(/\bFastAPI\s*\([^)]*debug\s*=\s*True|\bStarlette\s*\([^)]*debug\s*=\s*True/g, { kind: 'debug-mode', severity: 'medium', confidence: 'high', detail: 'debug=True makes FastAPI/Starlette return tracebacks to clients on errors.' });
    add(/config\s*\[\s*["']SESSION_COOKIE_(?:SECURE|HTTPONLY)["']\s*\]\s*=\s*False|\bSESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False\s*[,)]/g, { kind: 'cookie-insecure', severity: 'medium', confidence: 'medium', detail: 'Flask session cookie security flag is turned off.' });
  }
  add(/\b(?:traceback\.format_exc\s*\(\s*\)|str\s*\(\s*e(?:rr|xc)?\s*\))(?=[^\n]*(?:return|jsonify|JSONResponse|HTTPException|Response))|(?:return|jsonify\s*\(|JSONResponse\s*\()[^\n]*traceback\.format_exc/g, { kind: 'debug-mode', severity: 'low', confidence: 'medium', detail: 'Exception details or a traceback appear to be returned to the client.' });
  // Cookies
  for (const m of matchAll(/\.set_cookie\s*\(/g, code)) {
    const args = callArgs(file, m.index + m[0].length - 1) ?? '';
    const name = /^\s*(?:key\s*=\s*)?["']([^"']+)["']/.exec(args)?.[1] ?? '';
    if (!SENSITIVE_COOKIE.test(name)) continue;
    const problems: string[] = [];
    if (!/httponly\s*=\s*True/i.test(args)) problems.push('HttpOnly not set');
    if (!/secure\s*=\s*(?:True|not\b|[a-z_.]+\b(?<!False))/i.test(args)) problems.push('Secure not set');
    if (problems.length === 0) continue;
    hits.push({ kind: 'cookie-insecure', line: lineAt(file, m.index), severity: 'medium', confidence: 'high', detail: `Cookie "${name}" is set with ${problems.join(' and ')}.` });
  }
  // TLS
  add(/\b(?:requests|httpx|session|client|s)\s*\.\s*(?:get|post|put|patch|delete|request|Client|AsyncClient)\s*\([^)]*verify\s*=\s*False/g, { kind: 'tls-disabled', severity: 'high', confidence: 'high', detail: 'An HTTP request is made with verify=False.' });
  add(/ssl\s*\.\s*_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False/g, { kind: 'tls-disabled', severity: 'high', confidence: 'high', detail: 'TLS certificate or hostname verification is disabled.' });
  // CSRF
  for (const m of matchAll(/@csrf_exempt\b|WTF_CSRF_ENABLED['"]?\s*[\]:=]\s*False|csrf\s*\.\s*exempt\s*\(/g, code)) {
    const near = code.slice(m.index, m.index + 300);
    if (/webhook|stripe|signature|hmac|callback/i.test(near)) continue;
    hits.push({ kind: 'csrf-disabled', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'CSRF protection is turned off here.' });
  }
  return dedupe(hits);
}

function runConfigFile(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  for (const m of matchAll(/^\s*-?\s*["']?(?:\w+_)?DEBUG["']?\s*[:=]\s*["']?(?:true|1|yes|on|True)["']?\s*$/gm, file.code)) {
    hits.push({ kind: 'debug-mode', line: lineAt(file, m.index), severity: /prod/i.test(file.path) ? 'medium' : 'low', confidence: 'medium', detail: `Debug mode is enabled in ${file.path}.` });
  }
  for (const m of matchAll(/NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*["']?0/g, file.code)) {
    hits.push({ kind: 'tls-disabled', line: lineAt(file, m.index), severity: 'high', confidence: 'high', detail: 'NODE_TLS_REJECT_UNAUTHORIZED=0 disables certificate checks.' });
  }
  for (const m of matchAll(/Access-Control-Allow-Origin["']?\s*[:=,]\s*(?:value\s*[:=]\s*)?["']\*["']/gi, file.code)) {
    hits.push({ kind: 'cors-open', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'A hosting/proxy config sets Access-Control-Allow-Origin: *.' });
  }
  return dedupe(hits);
}
