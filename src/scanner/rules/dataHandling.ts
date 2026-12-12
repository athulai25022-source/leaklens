import { lineAt } from '../lex';
import type { AnalyzedFile, ProjectHit, Rule, RuleHit, ScanContext } from '../types';
import { dedupe, isClientFile, matchAll } from './util';

const CRYPTO = { id: 'OWASP A02:2021', label: 'Cryptographic Failures' };
const SENSITIVE_WORD = /\b(?:password|passwd|pwd|secret|token|api_?key|apiKey|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|otp)\b|req\.body|request\.body|request\.(?:json|form|data|get_json)|req\.headers|request\.headers/i;
const SECRET_CONTEXT = /password|passwd|pwd|secret|token|sign|auth|session|otp|reset|verify|api_?key/i;
const DATA_FILE = /\.(?:sqlite3?|db|db3|mdb|accdb|dump|bak|sql\.gz|sql\.zip|sql\.bz2|tar\.gz\.bak|rdb|bson|archive)$/i;
const PII_EXPORT = /(?:^|\/)[^/]*(?:user|customer|client|member|patient|employee|subscriber|lead|contact|email|account|order|payment|export|dump|backup)[^/]*\.(?:csv|xlsx|xls|jsonl|ndjson)$/i;
export const SECRET_FILE = /(?:^|\/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|key|p12|pfx|jks|keystore|ppk|kdbx|asc|gpg|ovpn))$|(?:^|\/)(?:\.htpasswd|\.pgpass|\.netrc|credentials\.json|service[-_]?account[^/]*\.json|client_secret[^/]*\.json|\.git-credentials)$/i;
const EXCLUDED = /(?:^|\/)(?:node_modules|\.git|vendor|dist|build|\.next|\.venv|venv|Pods)\//;

export const dataHandlingRule: Rule = {
  id: 'LL-PRIV-014',
  name: 'Sensitive data handling and cryptography',
  summary: 'Secrets and request bodies written to logs, weak hashing and ciphers (MD5/SHA-1 for secrets, ECB, createCipher, fixed IVs), tokens in URLs, XML external entities, production source maps, plain-HTTP API calls, and committed databases, backups and data exports.',
  appliesTo: ['js', 'py', 'source', 'config'],
  kinds: {
    'log-sensitive': {
      title: 'Sensitive data written to logs',
      why: 'This log statement includes a password, token, secret, auth header or a whole request body. Logs are kept for a long time, copied to third-party services and read by many people, so the secrets in them leak easily.',
      attackScenario: ['Someone gains access to logs (log service, shared dashboard, support export, leaked backup).', 'They search for tokens and passwords.', 'They use them to sign in as users or call your APIs.'],
      fix: ['Remove the sensitive value from the log, or log only a non-sensitive identifier (user id, request id).', 'Use a logger with redaction (pino redact, structlog processors) for auth headers, cookies and password fields.'],
      secureBehaviour: 'Logs never contain passwords, tokens, secrets, card data or full request bodies.',
      test: 'Add a test that calls the endpoint with a known fake password and asserts it does not appear in captured log output.',
      verifyHint: 'Check whether this only runs in local development and what the variable actually contains.',
      references: [{ id: 'CWE-532', label: 'Insertion of Sensitive Information into Log File' }, { id: 'OWASP A09:2021', label: 'Security Logging and Monitoring Failures' }],
    },
    'weak-hash': {
      title: 'Weak hash used for a password or secret',
      why: 'MD5 and SHA-1 (and any fast, unsalted hash for passwords) can be cracked or forged quickly. If the database leaks, password hashes made this way are recovered in bulk.',
      attackScenario: ['The user table leaks (SQL injection, backup, misconfigured storage).', 'The attacker cracks the fast hashes with GPUs and wordlists.', 'They log in as users, and try the same passwords on other sites.'],
      fix: ['For passwords use bcrypt, scrypt or Argon2 (argon2-cffi, bcrypt, passlib, @node-rs/argon2) with per-user salts.', 'For signatures/tokens use HMAC-SHA-256 or better; compare with a constant-time function.'],
      secureBehaviour: 'Passwords are stored only with a slow, salted password hash; integrity checks use HMAC-SHA-256+.',
      test: 'Add a test that stored password hashes start with the expected algorithm prefix ($2b$, $argon2id$).',
      verifyHint: 'MD5/SHA-1 for cache keys or ETags is fine; this matters only for passwords, tokens and signatures.',
      references: [{ id: 'CWE-328', label: 'Use of Weak Hash' }, { id: 'CWE-916', label: 'Password Hash With Insufficient Computational Effort' }, CRYPTO],
    },
    'weak-cipher': {
      title: 'Weak or broken encryption',
      why: 'This uses a deprecated or broken cipher setup (createCipher without an IV, ECB mode, DES/RC4, or a hardcoded IV). Encrypted data can leak patterns or be decrypted and modified.',
      attackScenario: ['An attacker obtains encrypted values (database leak, cookies, URLs).', 'The weak mode reveals patterns or allows tampering.', 'They recover or forge sensitive data.'],
      fix: ['Use AES-256-GCM (crypto.createCipheriv with a random 12-byte IV per message) or a high-level library (libsodium, Fernet / cryptography).', 'Never reuse or hardcode IVs; store the IV and auth tag with the ciphertext.'],
      secureBehaviour: 'Data is encrypted with an authenticated mode and a fresh random IV each time.',
      test: 'Add a test that encrypting the same value twice gives different ciphertexts and that tampered ciphertext fails to decrypt.',
      verifyHint: 'Check what is being encrypted and whether this code path is still used.',
      references: [{ id: 'CWE-327', label: 'Use of a Broken or Risky Cryptographic Algorithm' }, { id: 'CWE-329', label: 'Generation of Predictable IV' }, CRYPTO],
    },
    'token-in-url': {
      title: 'Token or API key sent in a URL',
      why: 'Credentials in URLs end up in browser history, server and proxy logs, analytics and Referer headers sent to other sites.',
      attackScenario: ['The URL is logged by a server, proxy or analytics tool, or leaked through the Referer header.', 'Someone with access to those logs copies the token.', 'They reuse it to access the account or API.'],
      fix: ['Send tokens in the Authorization header or a secure cookie, and API keys only from the server.', 'For one-time links (reset, magic link) use short-lived single-use tokens and exchange them immediately.'],
      secureBehaviour: 'Long-lived credentials never appear in URLs.',
      test: 'Add a test asserting that API calls send credentials via headers and that no request URL contains token= or key=.',
      verifyHint: 'Single-use, short-lived tokens in email links are an accepted pattern.',
      references: [{ id: 'CWE-598', label: 'Use of GET Request Method With Sensitive Query Strings' }],
    },
    'xxe': {
      title: 'XML parser may resolve external entities',
      why: 'The XML parser is configured (or defaults) to resolve external entities while parsing request data. A crafted XML document can make the server read local files or call internal URLs.',
      attackScenario: ['An attacker uploads or posts an XML document with an external entity.', 'The parser resolves it.', 'Server files or internal services are exposed in the response or errors.'],
      fix: ['Use defusedxml in Python; in Node do not enable noent/external entities; disable DTDs (resolve_entities=False, no_network=True).'],
      secureBehaviour: 'Untrusted XML is parsed with DTDs and external entities disabled.',
      test: 'Add a test that posts XML with an external entity and asserts it is rejected or not expanded.',
      verifyHint: 'Only relevant if the XML comes from users or third parties.',
      references: [{ id: 'CWE-611', label: 'Improper Restriction of XML External Entity Reference' }],
    },
    'source-maps': {
      title: 'Source maps published in production',
      why: 'Production source maps let anyone download your original frontend source code, including comments, internal API routes and logic that helps attackers find weaknesses.',
      attackScenario: ['An attacker downloads the .map files from your site.', 'They read the original source, internal endpoints and comments.', 'They find weaknesses faster.'],
      fix: ['Disable public source maps for production builds, or upload them privately to your error tracker (hidden source maps).'],
      secureBehaviour: 'Production builds do not serve source maps publicly.',
      test: 'After building, assert that no .map files are in the deploy output (or that they are not referenced).',
      verifyHint: 'Lower risk for open-source projects whose code is public anyway.',
      references: [{ id: 'CWE-540', label: 'Inclusion of Sensitive Information in Source Code' }],
    },
    'cleartext-http': {
      title: 'API called over plain HTTP',
      why: 'This request goes to a non-local server over http://, so anyone on the network path can read or change it, including any tokens or personal data it carries.',
      attackScenario: ['A user or server is on a network the attacker can observe (public Wi-Fi, compromised router).', 'The attacker reads or modifies the HTTP request and response.', 'Tokens or data are stolen, or responses are tampered with.'],
      fix: ['Use https:// for every external endpoint and enable HSTS on your own domains.'],
      secureBehaviour: 'All traffic to non-local hosts uses HTTPS.',
      test: 'Add a lint rule or test that fails on http:// URLs outside localhost.',
      verifyHint: 'Fine for localhost, internal service names inside a private network, or XML namespaces.',
      references: [{ id: 'CWE-319', label: 'Cleartext Transmission of Sensitive Information' }],
    },
    'committed-data': {
      title: 'Database, backup or data export committed with the code',
      why: 'A database file, dump, backup or data export is part of the uploaded project. These usually contain real user records, password hashes or tokens, and anyone with access to the repository can read them.',
      attackScenario: ['Someone gets access to the repository or a deployed copy (public repo, leaked clone, misconfigured static hosting).', 'They download the file.', 'Personal data, hashes or tokens are exposed.'],
      fix: ['Delete the file from the repository and its history (git filter-repo / BFG), and add the pattern to .gitignore.', 'If it held real data, treat it as a data exposure: rotate credentials it contains and follow your breach process.', 'Use seed scripts with fake data instead.'],
      secureBehaviour: 'No databases, dumps or real data exports are stored in the repository.',
      test: 'Add a pre-commit / CI check that rejects these file types.',
      verifyHint: 'Ignore if the file only contains generated fake fixture data.',
      references: [{ id: 'CWE-538', label: 'Insertion of Sensitive Information into Externally-Accessible File or Directory' }],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;
    const push = (i: number, h: Omit<RuleHit, 'line'>) => hits.push({ ...h, line: lineAt(file, i) });
    const testFile = /(?:^|\/)(?:tests?|__tests__|spec|e2e|fixtures?)\/|\.(?:test|spec)\.\w+$|(?:^|\/)test_[^/]+\.py$/.test(file.path);
    const lineOf = (i: number) => file.lines[lineAt(file, i) - 1] ?? '';

    if (file.kind === 'js' || file.kind === 'py' || file.kind === 'source') {
      // Logging
      if (!testFile) {
        const logRe = /\b(?:console\.(?:log|info|debug|warn|error)|logger\.(?:info|debug|warn|warning|error|log|trace)|logging\.(?:info|debug|warning|error)|log\.(?:info|debug|warn|error|Printf|Println)|print|System\.out\.println|NSLog)\s*\(/g;
        for (const m of matchAll(logRe, code)) {
          const end = code.indexOf(')', m.index);
          const raw = file.content.slice(m.index, Math.min(end > 0 ? end + 1 : m.index + 200, m.index + 300));
          const args = code.slice(m.index, Math.min(end > 0 ? end + 1 : m.index + 200, m.index + 300));
          if (!SENSITIVE_WORD.test(args)) continue;
          // only identifiers / expressions count, not words inside a message string, unless the string interpolates
          const exprs = args.replace(/^[^(]*\(/, '');
          const sensitiveExpr = /(?:^|[,(\s{+])(?:[\w$.]*\.)?(?:password|passwd|pwd|secret|token|accessToken|refreshToken|apiKey|api_key|authorization|cookie|cardNumber|card_number|cvv|ssn)\b(?!\s*:)|req\.body\b|request\.body\b|request\.(?:json|form|data|get_json)\b|req\.headers\b(?!\s*\[)|request\.headers\b(?!\s*\[)|headers\[['"]authorization['"]\]|headers\.authorization/i.test(exprs);
          const interpolated = /\$\{[^}]*(?:password|token|secret|apiKey|authorization|req\.body)[^}]*\}|\{[^}]*(?:password|token|secret|api_key|authorization)[^}]*\}/i.test(raw);
          if (!sensitiveExpr && !interpolated) continue;
          if (/\b(?:length|\.slice\(0,\s*[0-8]\)|mask|redact|hash|exists|!!|typeof|Boolean\()/.test(args) || /\bif\s*\(|missing|not set|invalid|expired|required/i.test(raw)) continue;
          const body = /req\.body|request\.(?:body|json|form|data|get_json)|headers/i.test(args);
          push(m.index, { kind: 'log-sensitive', severity: body ? 'low' : 'medium', confidence: 'medium', detail: body ? 'A whole request body or header set is logged; it can contain passwords and tokens.' : 'A password, token or secret value is included in a log statement.' });
        }
      }

      // Weak hashes in secret contexts
      for (const m of matchAll(/createHash\s*\(\s*['"](md5|sha1|md4)['"]|hashlib\.(md5|sha1)\s*\(|\b(?:MD5|SHA1)\.(?:new|create)\b|CryptoJS\.(MD5|SHA1)\s*\(|\bmd5\s*\((?!\s*\))|DigestUtils\.(md5|sha1)|MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)"/gi, code)) {
        const around = code.slice(Math.max(0, m.index - 200), m.index + 200);
        if (!SECRET_CONTEXT.test(around) || /etag|cache|checksum|fingerprint|gravatar|filename|content_hash|file_?hash/i.test(around)) continue;
        if (file.kind !== 'source' && /pass(?:word|wd)?|pwd/i.test(around)) continue; // password hashing in JS/Python is reported by LL-AUTH-008
        push(m.index, { kind: 'weak-hash', severity: /password|passwd|pwd/i.test(around) ? 'high' : 'medium', confidence: 'medium', detail: `${(m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? 'MD5/SHA-1').toUpperCase()} is used near password/token/signature handling.` });
      }
      // Fast unsalted SHA-256 of passwords (JS/Python are covered by LL-AUTH-008)
      if (file.kind === 'source') for (const m of matchAll(/(?:createHash\s*\(\s*['"]sha(?:256|512)['"]\s*\)\s*\.update\s*\(|hashlib\.sha(?:256|512)\s*\()\s*[^)]*\b(?:password|passwd|pwd)\b/gi, code))
        push(m.index, { kind: 'weak-hash', severity: 'high', confidence: 'medium', title: 'Password hashed with a fast hash', detail: 'A password is hashed with plain SHA-256/512, which is far too fast to resist cracking.' });

      // Weak ciphers / IVs
      for (const m of matchAll(/crypto\.createCipher\s*\(|createDecipher\s*\(|['"](?:aes-\d+-ecb|des(?:-ede3?)?(?:-cbc|-ecb)?|rc4|bf-ecb)['"]|\bAES\.MODE_ECB\b|\bDES3?\.new\s*\(|\bARC4\.new\s*\(|Cipher\.getInstance\s*\(\s*"(?:AES|DES[^"]*|AES\/ECB[^"]*)"\s*\)|CryptoJS\.mode\.ECB/g, code))
        push(m.index, { kind: 'weak-cipher', severity: 'high', confidence: 'high', detail: `${m[0].replace(/\s*\($/, '')} is a broken or deprecated encryption setup.` });
      for (const m of matchAll(/createCipheriv\s*\(\s*[^,]+,\s*[^,]+,\s*(?:Buffer\.(?:alloc|from)\s*\(\s*(?:\d+|['"][^'"]*['"])|['"][^'"]+['"])|\biv\s*=\s*(?:b['"][^'"]{8,}['"]|bytes\(\d+\)|b'\\x00)|AES\.new\s*\([^)]*\biv\s*=\s*b['"]/g, code)) {
        if (/randomBytes|urandom|get_random_bytes|secrets\./.test(lineOf(m.index))) continue;
        push(m.index, { kind: 'weak-cipher', severity: 'high', confidence: 'medium', title: 'Fixed or zero IV used for encryption', detail: 'The IV is a constant, so identical inputs produce identical ciphertexts and some modes become breakable.' });
      }

      // XXE
      for (const m of matchAll(/\bnoent\s*:\s*true|resolve_entities\s*=\s*True|XMLInputFactory\.IS_SUPPORTING_EXTERNAL_ENTITIES\s*,\s*true|\b(?:etree|ET|minidom|ElementTree|lxml\.etree)\.(?:fromstring|parse|parseString|XML)\s*\(\s*(?:request\.|req\.|await\s+request\.|body\b|data\b|xml_data\b|payload\b)/g, code))
        push(m.index, { kind: 'xxe', severity: /noent|resolve_entities|IS_SUPPORTING/.test(m[0]) ? 'high' : 'medium', confidence: 'medium', detail: 'XML from the request is parsed with a parser that may resolve external entities.' });

      // Tokens in URLs
      for (const m of matchAll(/(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|requests\.(?:get|post|put|delete)|http\.(?:get|post)|httpx\.\w+|window\.location(?:\.href)?\s*=|redirect)\s*\(?\s*[`'"f]?[^\n;]*?[?&](?:token|access_token|auth_token|api_?key|apikey|key|secret|password|session|jwt)=(?:\$\{|['"`]\s*\+|\{)/gi, code)) {
        if (/maps\.googleapis|youtube|recaptcha/i.test(m[0])) continue;
        push(m.index, { kind: 'token-in-url', severity: isClientFile(file) ? 'medium' : 'low', confidence: 'medium', detail: 'A credential is placed in a URL query string.' });
      }

      // Plain-http calls to non-local hosts
      if (!testFile)
        for (const m of matchAll(/(?:fetch|axios(?:\.\w+)?|requests\.\w+|httpx\.\w+|http\.(?:get|post|request)|got(?:\.\w+)?|ky(?:\.\w+)?|urlopen|WebSocket)\s*\(\s*[`'"]((?:http|ws):\/\/([^/'"`:$]+))/g, code)) {
          const host = m[2];
          if (/^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[?::1|host\.docker\.internal|[\w-]+$)/.test(host) || /example\.(?:com|org)|\.local$|\.internal$|\.test$/.test(host)) continue;
          push(m.index, { kind: 'cleartext-http', severity: 'medium', confidence: 'high', detail: `Request to ${m[1]} uses an unencrypted connection.` });
        }
    }

    // Production source maps
    const name = file.path.split('/').pop()!;
    if (/^next\.config\./.test(name)) for (const m of matchAll(/productionBrowserSourceMaps\s*:\s*true/g, code)) push(m.index, { kind: 'source-maps', severity: 'low', confidence: 'high', detail: 'productionBrowserSourceMaps exposes the original frontend source.' });
    if (/^vite\.config\./.test(name)) for (const m of matchAll(/sourcemap\s*:\s*(?:true|['"]inline['"])/g, code)) push(m.index, { kind: 'source-maps', severity: 'low', confidence: 'medium', detail: 'Vite builds publish source maps.' });
    if (/^webpack[\w.-]*\.config\./.test(name) && /mode\s*:\s*['"]production['"]/.test(code))
      for (const m of matchAll(/devtool\s*:\s*['"](?:source-map|inline-source-map|eval-source-map)['"]/g, code)) push(m.index, { kind: 'source-maps', severity: 'low', confidence: 'medium', detail: 'The production webpack build publishes source maps.' });
    if (/^angular\.json$/.test(name)) for (const m of matchAll(/"production"\s*:\s*\{[^}]*"sourceMap"\s*:\s*true/g, code)) push(m.index, { kind: 'source-maps', severity: 'low', confidence: 'medium', detail: 'The production Angular build publishes source maps.' });

    return dedupe(hits);
  },

  runProject(ctx: ScanContext): ProjectHit[] {
    const hits: ProjectHit[] = [];
    for (const p of ctx.allPaths) {
      if (EXCLUDED.test(p)) continue;
      const fixture = /(?:^|\/)(?:tests?|__tests__|fixtures?|testdata|test-data|examples?|samples?|mocks?)\//i.test(p);
      if (DATA_FILE.test(p) || PII_EXPORT.test(p)) {
        hits.push({ file: p, line: 1, kind: 'committed-data', severity: fixture ? 'low' : PII_EXPORT.test(p) ? 'medium' : 'high', confidence: fixture ? 'low' : 'medium', detail: `${p.split('/').pop()} looks like a ${PII_EXPORT.test(p) ? 'data export' : 'database, dump or backup'} file.`, groupKey: 'data-files' });
      }
    }
    return hits;
  },
};
