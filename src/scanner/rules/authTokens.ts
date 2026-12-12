import { callArgs, lineAt, literalAtOrAfter } from '../lex';
import type { AnalyzedFile, FindingContent, Rule, RuleHit, ScanContext } from '../types';
import { endpointsOf, matchPath } from './endpoints';
import { dedupe, isClientFile, matchAll } from './util';

const JWT_REFS = [
  { id: 'CWE-347', label: 'Improper Verification of Cryptographic Signature' },
  { id: 'OWASP A07:2021', label: 'Identification and Authentication Failures' },
  { id: 'OWASP API2:2023', label: 'Broken Authentication' },
];

const base = (o: Partial<FindingContent> & Pick<FindingContent, 'title' | 'why' | 'attackScenario' | 'fix' | 'secureBehaviour' | 'test' | 'verifyHint'>): FindingContent => ({
  references: JWT_REFS,
  ...o,
});

/** Weak / default secrets seen in tutorials and AI-generated code. */
const WEAK_SECRET = /^(?:secret|secretkey|secret[-_]?key|mysecret|my[-_]?secret(?:[-_]?key)?|jwt[-_]?secret|your[-_]?(?:jwt[-_]?)?secret(?:[-_]?key)?|changeme|change[-_]?me|password|supersecret|super[-_]?secret(?:[-_]?key)?|default|dev|development|test|keyboard cat|shhhhh+|s3cr3t|123456|abc123|token|key)$/i;

export const authTokensRule: Rule = {
  id: 'LL-AUTH-008',
  name: 'Authentication: JWT, sessions, tokens and passwords',
  summary:
    'JWTs decoded without verification, "none" algorithm, hardcoded or weak signing secrets, tokens without expiry, refresh tokens without rotation, tokens in localStorage, plain-text or weakly hashed passwords, and Math.random/random for security tokens.',
  appliesTo: ['js', 'py'],
  kinds: {
    'jwt-no-verify': base({
      title: 'JWT decoded without verifying its signature',
      why: 'Decoding a JWT only reads its contents; it does not check the signature. Anyone can create a token with any user id or role. If this decoded value is used to decide who the user is, an attacker can sign in as anyone.',
      attackScenario: [
        'An attacker takes any JWT (or makes one) and edits the payload, e.g. changing the user id or role to admin.',
        'The server decodes it without checking the signature and trusts the edited claims.',
        'The attacker acts as another user or as an admin.',
      ],
      fix: [
        'Use the verifying function (jsonwebtoken jwt.verify / jose jwtVerify / PyJWT jwt.decode with the key and algorithms) for anything used for auth.',
        'Never set verify_signature to False outside tests.',
        'Pin the expected algorithm(s) explicitly.',
      ],
      secureBehaviour: 'Tokens with an invalid or missing signature, wrong algorithm or expired exp are rejected with 401.',
      test: 'Add a test that sends a token whose payload was modified (or signed with a different key) and asserts 401.',
      verifyHint: 'Check whether the decoded value is used for authentication/authorization, or only for display after the token was verified elsewhere.',
    }),
    'jwt-alg-none': base({
      title: 'JWT verification accepts "none" or does not pin the algorithm',
      why: 'If the "none" algorithm is allowed, tokens without any signature are accepted. If algorithms are not pinned, some libraries can be tricked into verifying with the wrong algorithm.',
      attackScenario: [
        'An attacker creates a token with alg set to none (or a different algorithm) and claims of their choice.',
        'The server accepts it because the algorithm is not restricted.',
        'The attacker is treated as any user they choose.',
      ],
      fix: ['Pass an explicit allow-list: jwt.verify(token, key, { algorithms: ["HS256"] }) / jwt.decode(token, key, algorithms=["HS256"]). Never include "none".'],
      secureBehaviour: 'Only tokens signed with the expected algorithm and key are accepted.',
      test: 'Add a test that sends an unsigned token (alg none) and asserts 401.',
      verifyHint: 'Check the library version and options; newer versions reject none by default but pinning is still recommended.',
    }),
    'jwt-weak-secret': base({
      title: 'JWT signed with a hardcoded or weak secret',
      why: 'The key used to sign tokens is written in the code or falls back to a default value. Anyone who has the code (or guesses the common default) can create valid tokens for any user, including admins.',
      attackScenario: [
        'An attacker reads the secret from the code, or guesses a common default like "secret".',
        'They sign their own token with any user id or role.',
        'The server accepts it as genuine.',
      ],
      fix: [
        'Generate a long random secret (32+ bytes) and load it from an environment variable / secret manager.',
        'Fail at startup if it is missing, instead of falling back to a default.',
        'Rotate the secret (this logs everyone out) since the old one is exposed.',
      ],
      secureBehaviour: 'Tokens are signed with a long random secret that is not in the code; the app refuses to start without it.',
      test: 'Add a test that the app throws at startup when JWT_SECRET is unset, and that a token signed with the old/default secret is rejected.',
      verifyHint: 'Check whether this code path is only used in tests.',
      references: [{ id: 'CWE-798', label: 'Use of Hard-coded Credentials' }, { id: 'CWE-321', label: 'Use of Hard-coded Cryptographic Key' }],
    }),
    'jwt-no-expiry': base({
      title: 'JWT issued without expiry (or with a very long lifetime)',
      why: 'A token without an expiry (or valid for months) keeps working forever if it leaks: from logs, a stolen device or an XSS bug. It also cannot be "logged out" without extra infrastructure.',
      attackScenario: [
        'A user\'s token leaks, for example through a browser extension, log file or XSS.',
        'Because it never expires, the attacker can keep using it.',
        'They keep access long after the user changed their password or logged out.',
      ],
      fix: [
        'Give access tokens a short lifetime (e.g. expiresIn: "15m" / exp claim) and use refresh tokens for longer sessions.',
        'Rotate refresh tokens on use and store them server-side so they can be revoked.',
      ],
      secureBehaviour: 'Access tokens expire within minutes to hours; expired tokens get 401.',
      test: 'Add a test that creates a token, advances time past its lifetime (fake timers) and asserts it is rejected.',
      verifyHint: 'Check whether exp is added elsewhere (e.g. in the payload object built earlier).',
      references: [{ id: 'CWE-613', label: 'Insufficient Session Expiration' }],
    }),
    'refresh-no-rotation': base({
      title: 'Refresh token endpoint without visible rotation or revocation',
      why: 'This refresh endpoint issues new tokens, but no check against a stored/revocable refresh token and no rotation was found. A stolen refresh token can then be used indefinitely, even after logout.',
      attackScenario: [
        'An attacker obtains a user\'s refresh token.',
        'They call the refresh endpoint repeatedly to get fresh access tokens.',
        'Because the old token is never invalidated or checked against a store, the user cannot cut off access by logging out.',
      ],
      fix: [
        'Store refresh tokens (or their hash) server-side with user id and expiry.',
        'On refresh: verify it exists and is not revoked, then delete/rotate it and issue a new one (refresh token rotation).',
        'Revoke all refresh tokens on logout and password change; detect reuse of an old token.',
        'Send refresh tokens only in HttpOnly, Secure, SameSite cookies.',
      ],
      secureBehaviour: 'Each refresh token works once; reused, revoked or expired refresh tokens get 401 and logging out invalidates them.',
      test: 'Add a test that uses a refresh token twice and asserts the second use is rejected, and that a refresh token is rejected after logout.',
      verifyHint: 'Check whether rotation/revocation happens in a helper or service called by this handler.',
      references: [{ id: 'CWE-613', label: 'Insufficient Session Expiration' }, { id: 'OWASP API2:2023', label: 'Broken Authentication' }],
    }),
    'token-localstorage': base({
      title: 'Auth token stored in localStorage / sessionStorage',
      why: 'Any script running on the page can read localStorage. If the site ever has an XSS bug (or a compromised third-party script), the token can be stolen and used elsewhere. Refresh tokens there are especially risky because they are long-lived.',
      attackScenario: [
        'An attacker gets script to run on your page (XSS, malicious npm package, compromised analytics script).',
        'The script reads the token from localStorage and sends it to the attacker.',
        'The attacker uses the token from their own machine to act as the user.',
      ],
      fix: [
        'Keep refresh tokens (and ideally session/access tokens) in HttpOnly, Secure, SameSite cookies set by the server.',
        'If a token must live in JS, keep it in memory only, short-lived, and refresh via an HttpOnly cookie.',
      ],
      secureBehaviour: 'No long-lived auth token is readable from page JavaScript.',
      test: 'Add a test (or e2e check) that after sign-in localStorage and sessionStorage contain no auth/refresh token, and the session cookie is HttpOnly.',
      verifyHint: 'Check what is stored: an opaque UI preference is fine; access/refresh/JWT tokens are not.',
      references: [{ id: 'CWE-922', label: 'Insecure Storage of Sensitive Information' }],
    }),
    'password-plaintext': base({
      title: 'Password stored or compared in plain text',
      why: 'Passwords appear to be stored or compared without a password hashing function. If the database leaks, every user\'s password is exposed, and users often reuse passwords on other sites.',
      attackScenario: [
        'The database is exposed through a backup, a SQL injection or a misconfigured access rule.',
        'Passwords are readable directly (or cracked instantly from a fast hash like MD5/SHA).',
        'Attackers log in to users\' accounts here and on other sites where the password was reused.',
      ],
      fix: [
        'Hash passwords with bcrypt, scrypt or Argon2 (Node: bcrypt/argon2; Python: passlib, argon2-cffi, Django make_password / check_password).',
        'Compare with the library\'s verify function, which is constant-time.',
        'Migrate existing passwords: rehash on next login and force reset for the rest.',
      ],
      secureBehaviour: 'Only slow, salted password hashes are stored; logins compare using the hashing library\'s verify function.',
      test: 'Add a test that creates a user and asserts the stored password field is not equal to the input and matches the bcrypt/argon2 format, and that login still works.',
      verifyHint: 'Check whether the value was hashed earlier in the code path (e.g. a model hook or serializer).',
      references: [{ id: 'CWE-256', label: 'Plaintext Storage of a Password' }, { id: 'CWE-916', label: 'Use of Password Hash With Insufficient Computational Effort' }],
    }),
    'insecure-random': base({
      title: 'Predictable random value used for a security token',
      why: 'Math.random() and Python\'s random module are not cryptographically secure. Tokens, OTP codes, reset links or session ids generated with them can be predicted by an attacker.',
      attackScenario: [
        'An attacker requests several codes/tokens and observes the values.',
        'Because the generator is predictable, they can work out the next values.',
        'They use a predicted reset token or OTP to take over an account.',
      ],
      fix: ['Use crypto.randomBytes / crypto.randomUUID / crypto.randomInt (Node) or the secrets module (secrets.token_urlsafe, secrets.randbelow) in Python.'],
      secureBehaviour: 'All security-relevant tokens and codes come from a cryptographically secure random generator.',
      test: 'Add a unit test asserting the token generator uses the crypto/secrets API (mock it) and produces values of the expected length.',
      verifyHint: 'Check whether the value is security-relevant (token, code, password, id used for access) or just cosmetic.',
      references: [{ id: 'CWE-338', label: 'Use of Cryptographically Weak PRNG' }],
    }),
  },

  run(file: AnalyzedFile, _ctx: ScanContext): RuleHit[] {
    return file.kind === 'py' ? runPython(file) : runJs(file);
  },
};

function weakLiteral(file: AnalyzedFile, from: number): { weak: boolean; literal: boolean } {
  const lit = literalAtOrAfter(file, from);
  if (!lit || lit.interpolated) return { weak: false, literal: false };
  const gap = file.code.slice(from, lit.start);
  if (!/^\s*$/.test(gap)) return { weak: false, literal: false };
  return { weak: true, literal: true };
}

function runJs(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  const code = file.code;
  const usesJwtLib = /jsonwebtoken|['"]jose['"]|jwt-decode|jwt_decode|jwtDecode|@nestjs\/jwt|fast-jwt|\bjwt\./.test(code);

  if (usesJwtLib) {
    // decode without verify, used on the server
    const serverish = !isClientFile(file);
    for (const m of matchAll(/\bjwt\s*\.\s*decode\s*\(|\b(?:jwtDecode|jwt_decode|decodeJwt)\s*\(/g, code)) {
      if (!serverish) continue;
      if (/\bjwt\s*\.\s*verify\s*\(|jwtVerify\s*\(/.test(code) && !/\breq\b|\brequest\b|authorization/i.test(code.slice(m.index, m.index + 300))) continue;
      const ui = /authorization|req\s*\.\s*(?:headers|cookies)|bearer/i.test(code.slice(Math.max(0, m.index - 300), m.index + 300));
      hits.push({ kind: 'jwt-no-verify', line: lineAt(file, m.index), severity: ui ? 'critical' : 'high', confidence: ui ? 'high' : 'medium', detail: 'A JWT is decoded without signature verification in server code.' });
    }
    for (const m of matchAll(/\bjwt\s*\.\s*verify\s*\(/g, code)) {
      const args = callArgs(file, m.index + m[0].length - 1) ?? '';
      if (/algorithms\s*:\s*\[[^\]]*['"]none['"]/i.test(args)) {
        hits.push({ kind: 'jwt-alg-none', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: 'jwt.verify allows the "none" algorithm.' });
      }
      const parts = args.split(',');
      if (parts.length >= 2) {
        const keyStart = code.indexOf(',', m.index) + 1;
        const lit = literalAtOrAfter(file, keyStart);
        if (lit && !lit.interpolated && /^\s*$/.test(code.slice(keyStart, lit.start))) {
          hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: `jwt.verify uses a hardcoded secret${WEAK_SECRET.test(lit.value) ? ' that is a common default value' : ''}.` });
        }
      }
    }
    for (const m of matchAll(/\b(?:jwt|jsonwebtoken)\s*\.\s*sign\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const args = callArgs(file, open) ?? '';
      // secret = second argument
      const firstComma = (() => {
        let depth = 0;
        for (let i = open + 1; i < open + 1 + args.length; i++) {
          const c = code[i];
          if (c === '(' || c === '{' || c === '[') depth++;
          else if (c === ')' || c === '}' || c === ']') depth--;
          else if (c === ',' && depth === 0) return i;
        }
        return -1;
      })();
      if (firstComma !== -1) {
        const { literal } = weakLiteral(file, firstComma + 1);
        if (literal) {
          const lit = literalAtOrAfter(file, firstComma + 1)!;
          hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: `jwt.sign uses a hardcoded signing secret${WEAK_SECRET.test(lit.value) ? ' that is a common default value' : ''}.` });
        }
      }
      if (!/expiresIn|\bexp\s*:|expires_in/.test(args) && !/\bexp\s*:/.test(code.slice(Math.max(0, m.index - 600), m.index))) {
        hits.push({ kind: 'jwt-no-expiry', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'jwt.sign is called without expiresIn and no exp claim was found nearby.' });
      } else {
        const long = /expiresIn\s*:\s*['"`]?(\d+)\s*(d|days?|y|years?|w|weeks?)?['"`]?/.exec(args);
        if (long) {
          const n = Number(long[1]);
          const days = long[2] ? (/^y/.test(long[2]) ? n * 365 : /^w/.test(long[2]) ? n * 7 : n) : n / 86400;
          const isRefresh = /refresh/i.test(code.slice(Math.max(0, m.index - 200), m.index + args.length));
          if (days > (isRefresh ? 90 : 7)) {
            hits.push({ kind: 'jwt-no-expiry', line: lineAt(file, m.index), severity: 'low', confidence: 'medium', title: 'JWT with a very long lifetime', detail: `A ${isRefresh ? 'refresh' : 'access'} token is issued with a lifetime of about ${Math.round(days)} days.` });
          }
        }
      }
    }
  }
  // Fallback secrets: process.env.JWT_SECRET || 'secret'
  for (const m of matchAll(/process\.env\.(\w*(?:JWT|TOKEN|SESSION|AUTH|SIGNING)\w*(?:SECRET|KEY)\w*)\s*(?:\|\||\?\?)\s*(['"`])([^'"`\n]*)\2/g, code)) {
    hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'high', confidence: 'high', title: 'Signing secret falls back to a hardcoded default', detail: `If ${m[1]} is not set, a hardcoded fallback is used${WEAK_SECRET.test(m[3]) || m[3].length < 16 ? ' (a short/common value)' : ''}.` });
  }
  // express-session / cookie-session hardcoded secret
  for (const m of matchAll(/\b(?:session|cookieSession|expressSession)\s*\(\s*\{[^}]*?\bsecret\s*:\s*(['"`])([^'"`]*)\1/g, code)) {
    hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: WEAK_SECRET.test(m[2]) ? 'critical' : 'high', confidence: 'high', title: 'Session secret is hardcoded', detail: `The session signing secret is hardcoded${WEAK_SECRET.test(m[2]) ? ' and is a common default value' : ''}.` });
  }

  // Tokens in web storage
  for (const m of matchAll(/\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*(['"`])([^'"`]*)\1|\b(?:localStorage|sessionStorage)\s*\[\s*(['"`])([^'"`]*)\3\s*\]\s*=|\b(?:localStorage|sessionStorage)\s*\.\s*(\w*(?:token|jwt)\w*)\s*=/gi, code)) {
    const key = m[2] ?? m[4] ?? m[5] ?? '';
    if (!/token|jwt|auth|session|refresh|access|bearer|credential/i.test(key) || /csrf|theme|consent|redirect/i.test(key)) continue;
    const refresh = /refresh/i.test(key);
    hits.push({ kind: 'token-localstorage', line: lineAt(file, m.index), severity: refresh ? 'high' : 'medium', confidence: 'high', detail: `"${key}" is stored in browser storage, readable by any script on the page.` });
  }

  // Refresh endpoint without rotation/revocation
  for (const e of endpointsOf(file)) {
    if (!/\/(?:refresh|refresh-?token|token\/refresh)(?:\/|$)/.test(matchPath(e.path))) continue;
    const scope = e.framework === 'express' ? e.body : code;
    if (!/\b(?:jwt|jsonwebtoken)\s*\.\s*sign\s*\(|\bSignJWT\b|sign\w*Token\s*\(|generate\w*Token\s*\(|create\w*Token\s*\(|issue\w*Token\s*\(/.test(scope)) continue;
    if (/revok|rotat|blacklist|blocklist|denylist|\.delete|deleteOne|deleteMany|destroy|invalidat|findOne|findUnique|findFirst|refreshTokens?\s*\.\s*(?:has|includes|find)|redis\s*\.\s*(?:get|del)|tokenVersion|jti/i.test(scope)) continue;
    hits.push({ kind: 'refresh-no-rotation', line: e.line, severity: 'medium', confidence: 'low', detail: `${e.method.toUpperCase()} ${e.path} issues tokens but no lookup, rotation or revocation of the refresh token was found.` });
  }

  hits.push(...passwordChecks(file));
  hits.push(...randomChecks(file, /\bMath\s*\.\s*random\s*\(\s*\)/g));
  return dedupe(hits);
}

function runPython(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  const code = file.code;
  if (/\bjwt\b|\bjose\b/.test(code)) {
    for (const m of matchAll(/\bjwt\s*\.\s*decode\s*\(/g, code)) {
      const args = callArgs(file, m.index + m[0].length - 1) ?? '';
      if (/verify_signature["']?\s*:\s*False|verify\s*=\s*False/.test(args)) {
        hits.push({ kind: 'jwt-no-verify', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: 'jwt.decode is called with signature verification turned off.' });
      } else if (/algorithms\s*=\s*\[[^\]]*["']none["']/i.test(args)) {
        hits.push({ kind: 'jwt-alg-none', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: 'jwt.decode allows the "none" algorithm.' });
      } else if (!/algorithms\s*=/.test(args) && topLevelArgs(args).length >= 2) {
        hits.push({ kind: 'jwt-alg-none', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'jwt.decode is called without an explicit algorithms=[...] list.' });
      }
      const keyLit = /^\s*(?:key\s*=\s*)?[rbu]?["']([^"']*)["']\s*$/.exec(topLevelArgs(args)[1] ?? '');
      if (keyLit) hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: `jwt.decode uses a hardcoded key${WEAK_SECRET.test(keyLit[1]) ? ' that is a common default value' : ''}.` });
    }
    for (const m of matchAll(/\bjwt\s*\.\s*encode\s*\(/g, code)) {
      const args = callArgs(file, m.index + m[0].length - 1) ?? '';
      const keyLit = /^\s*(?:key\s*=\s*)?[rbu]?["']([^"']*)["']\s*$/.exec(topLevelArgs(args)[1] ?? '');
      if (keyLit) hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', detail: `jwt.encode uses a hardcoded signing key${WEAK_SECRET.test(keyLit[1]) ? ' that is a common default value' : ''}.` });
      const payload = topLevelArgs(args)[0] ?? '';
      const payloadVar = /^\s*(\w+)\s*$/.exec(payload)?.[1];
      const before = code.slice(Math.max(0, m.index - 600), m.index);
      const hasExp = /["']exp["']/.test(payload) || (!!payloadVar && new RegExp(`${payloadVar}\\s*(?:\\[\\s*["']exp["']|\\.update\\([^)]*exp|=\\s*\\{[^}]*["']exp["'])`).test(before));
      if (!hasExp) {
        hits.push({ kind: 'jwt-no-expiry', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'jwt.encode is called with a payload that has no "exp" claim.' });
      } else {
        const days = /timedelta\s*\(\s*days\s*=\s*(\d+)/.exec(payload + before.slice(-300))?.[1];
        const isRefresh = /refresh/i.test(before.slice(-300) + payload);
        if (days && Number(days) > (isRefresh ? 90 : 7)) {
          hits.push({ kind: 'jwt-no-expiry', line: lineAt(file, m.index), severity: 'low', confidence: 'medium', title: 'JWT with a very long lifetime', detail: `A ${isRefresh ? 'refresh' : 'access'} token is issued with a lifetime of ${days} days.` });
        }
      }
    }
  }
  // SECRET_KEY / JWT secret fallbacks: os.getenv("JWT_SECRET", "secret"), os.environ.get(..., "dev")
  for (const m of matchAll(/\bos\s*\.\s*(?:getenv|environ\s*\.\s*get)\s*\(\s*["'](\w*(?:SECRET|JWT|SIGNING)\w*)["']\s*,\s*["']([^"']*)["']/g, code)) {
    hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'high', confidence: 'high', title: 'Signing secret falls back to a hardcoded default', detail: `If ${m[1]} is not set, a hardcoded fallback is used${WEAK_SECRET.test(m[2]) || m[2].length < 16 ? ' (a short/common value)' : ''}.` });
  }
  for (const m of matchAll(/^\s*(?:app\.)?(?:config\s*\[\s*["'])?(SECRET_KEY|JWT_SECRET_KEY|JWT_SECRET)["']?\s*\]?\s*=\s*["']([^"']*)["']/gm, code)) {
    if (/^django-insecure-/.test(m[2]) || WEAK_SECRET.test(m[2]) || m[2].length < 16) {
      hits.push({ kind: 'jwt-weak-secret', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', title: `${m[1]} is hardcoded with a weak or default value`, detail: `${m[1]} signs sessions/tokens; a ${/^django-insecure-/.test(m[2]) ? 'Django development (django-insecure-) key' : 'short or common value'} is set in code.` });
    }
  }
  for (const e of endpointsOf(file)) {
    if (!/\/(?:refresh|refresh\/token|token\/refresh)(?:\/|$)/.test(matchPath(e.path))) continue;
    if (!/create_access_token|create_refresh_token|jwt\s*\.\s*encode|RefreshToken\.for_user|generate\w*token|issue\w*token/i.test(e.body)) continue;
    if (/revok|rotat|blacklist|blocklist|denylist|\.delete\(|invalidat|\.get\(|filter\(|first\(\)|redis|jti|get_jwt\(\)/i.test(e.body)) continue;
    hits.push({ kind: 'refresh-no-rotation', line: e.line, severity: 'medium', confidence: 'low', detail: `${e.method.toUpperCase()} ${e.path} issues tokens but no lookup, rotation or revocation of the refresh token was found.` });
  }
  hits.push(...passwordChecks(file));
  hits.push(...randomChecks(file, /\brandom\s*\.\s*(?:random|randint|choice|choices|randrange|getrandbits|sample)\s*\(/g));
  return dedupe(hits);
}

function passwordChecks(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  const code = file.code;
  // Comparing a stored password to input directly
  for (const m of matchAll(/\b\w+\s*\.\s*(?:password|passwd|pwd)\s*(?:===?|!==?)\s*[\w.[\]'"]*(?:password|passwd|pwd)\b|\b(?:password|passwd|pwd)\b[\w.[\]'"]*\s*(?:===?|!==?)\s*\w+\s*\.\s*(?:password|passwd|pwd)\b/gi, code)) {
    hits.push({ kind: 'password-plaintext', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', detail: 'A stored password is compared directly with ==/===, which suggests it is stored in plain text (and the comparison is not constant-time).' });
  }
  // Creating a user with the raw request password
  const rawCreate =
    file.kind === 'py'
      ? /\b(?:\w+\.objects\.create|\w+\s*\(\s*)[^)\n]*\bpassword\s*=\s*(?:request\.\w+(?:\[|\.get\()["']password["']|data\[["']password["']\]|\w+\.password)\s*[,)]/g
      : /\b(?:create|insert|insertOne|save|insertInto|values)\s*\(\s*\{[^}]*\bpassword\s*:\s*(?:req\.body\.password|body\.password|password)\s*[,}]/g;
  for (const m of matchAll(rawCreate, code)) {
    const before = code.slice(Math.max(0, m.index - 600), m.index + m[0].length);
    if (/bcrypt|argon|scrypt|hash|make_password|set_password|pbkdf2|create_user/i.test(before)) continue;
    hits.push({ kind: 'password-plaintext', line: lineAt(file, m.index), severity: 'critical', confidence: 'medium', detail: 'A user record is saved with the password from the request, and no hashing was found before it.' });
  }
  // Fast hashes for passwords
  const fastHash = file.kind === 'py' ? /\bhashlib\s*\.\s*(md5|sha1|sha224|sha256|sha512)\s*\(([^)\n]*)/g : /createHash\s*\(\s*['"`](md5|sha1|sha256|sha512)['"`]\s*\)([^;\n]*)/g;
  for (const m of matchAll(fastHash, code)) {
    if (!/pass(?:word|wd)?|pwd/i.test(m[2] + code.slice(m.index - 100 < 0 ? 0 : m.index - 100, m.index))) continue;
    hits.push({ kind: 'password-plaintext', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', title: `Password hashed with fast ${m[1].toUpperCase()} hash`, detail: `${m[1]} is fast to brute-force; passwords need bcrypt, scrypt or Argon2.` });
  }
  for (const m of matchAll(/bcrypt\s*\.\s*(?:hash|hashSync|genSalt|genSaltSync)\s*\([^)]*?\b([1-9])\s*\)|gensalt\s*\(\s*(?:rounds\s*=\s*)?([1-9])\s*\)/g, code)) {
    hits.push({ kind: 'password-plaintext', line: lineAt(file, m.index), severity: 'low', confidence: 'medium', title: 'bcrypt cost factor is too low', detail: `bcrypt is used with cost ${m[1] ?? m[2]}; use 10–12 or higher.` });
  }
  return hits;
}

function randomChecks(file: AnalyzedFile, re: RegExp): RuleHit[] {
  const hits: RuleHit[] = [];
  for (const m of matchAll(re, file.code)) {
    const lineStart = file.code.lastIndexOf('\n', m.index) + 1;
    const lineEnd = file.code.indexOf('\n', m.index);
    const line = file.code.slice(lineStart, lineEnd === -1 ? undefined : lineEnd);
    const prev = file.code.slice(Math.max(0, lineStart - 200), lineStart);
    if (!/token|otp|secret|password|passwd|reset|verif\w*code|code\s*=|nonce|salt|session|api_?key|invite|magic/i.test(line + (/(?:function|def)\s+\w*(?:token|otp|code|secret|password|nonce)/i.test(prev) ? ' token' : ''))) continue;
    if (/color|colour|delay|jitter|animation|shuffle|sample\s*\(\s*range|position|retry/i.test(line)) continue;
    hits.push({ kind: 'insecure-random', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', detail: 'A non-cryptographic random generator appears to be used for a security-relevant value.' });
  }
  return hits;
}


/** Split call arguments on commas at bracket depth 0 (string contents are not special-cased). */
function topLevelArgs(args: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const c of args) {
    if (c === '(' || c === '{' || c === '[') depth++;
    else if (c === ')' || c === '}' || c === ']') depth--;
    if (c === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out;
}
