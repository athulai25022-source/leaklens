# LeakLens

Local, static security scanner for apps built with AI agents. Upload source code, review possible issues, copy a fix prompt for your agent, then rescan to compare.

- Runs fully in the browser. No backend, no login, no external API. The production build ships a CSP with `connect-src 'none'`, so the page cannot send uploaded code anywhere.
- Code is read as text and never executed.
- Scans JavaScript/TypeScript (`.js .jsx .ts .tsx .mjs .cjs .vue .svelte .astro`), Python (`.py`), `.env*`, JSON, YAML/TOML/INI/Dockerfile, HTML/Jinja/EJS/Handlebars templates, SQL migrations and Firebase `.rules`. Skips `node_modules`, virtualenvs, build output, binaries, minified bundles, lock files and files over 1 MB.
- Understands routes in Express/Fastify/Hono, Next.js (app + pages), SvelteKit, Nuxt, Supabase Edge Functions, Firebase Functions, Flask, FastAPI and Django/DRF.

## Run

```
npm install
npm run dev        # http://localhost:5173
npm test           # rule + core + performance tests
npm run typecheck
npm run build && npm run preview
```

## Structure

```
src/scanner/          pure TS, no DOM — unit tested
  lex.ts              JS + Python lexers: comment stripping, string/template/f-string spans (no AST)
  secrets.ts          credential patterns + masking used for snippets, prompts and exports
  files.ts            intake: classifies every file (source, config, deps, mobile, iac, …) and skips build output, dependency folders and media
  deps.ts             offline parsers for package.json / lock files, requirements, pyproject, Pipfile, poetry/uv locks, go.mod, Gemfile…
  advisories.ts       bundled advisory, compromised-release, malicious-name and popular-package lists (no network)
  stack.ts            stack detection from dependencies, paths and imports
  rules/              one module per rule, registered in rules/index.ts
  rules/endpoints.ts  shared route discovery for every supported framework
  rules/links.ts      cross-file links: frontend calls → routes, client queries → tables/collections
  engine.ts           per-file rules, then project-wide checks; merges hits that share a group key into one finding with related locations
  compare.ts          baseline vs rescan: no longer detected / still present / new / file not in rescan
  prompt.ts           fix prompt for AI agents
  report.ts           TXT / JSON export, limitations text
src/views/            Overview, Findings, FindingDetail, Verify, Reports
sample-project/       vulnerable/ and safe/ (same paths) used by tests; safe/ doubles as "fixed code" for rescan
design-reference/     original UI mockups the app follows
```

## Rules

| ID | Detects |
|----|---------|
| LL-SECRET-001 | Hardcoded keys/tokens/passwords (40+ provider formats incl. OpenAI, Anthropic, Groq, Stripe, Supabase service_role, GitHub…), secrets in `.env`/YAML/Dockerfiles, secrets in public `VITE_`/`NEXT_PUBLIC_` vars, AI SDKs used from browser code, `.env` not in `.gitignore` |
| LL-RATE-002 | No visible rate limit on login/OTP/token, sign-up/password reset, payment, AI/LLM ("denial of wallet"), email/SMS and upload endpoints; uploads without size limits; huge body limits |
| LL-SQLI-003 | SQL via concatenation, template literals, f-strings, `%`, `.format()`; `$queryRawUnsafe`; NoSQL operator injection (`find(req.body)`, `$where`); Supabase `.or()` filter strings |
| LL-EXEC-004 | `exec`/`os.system`/`subprocess(shell=True)` with variables, `eval`/`exec`/`new Function`/`vm`, string timers, `pickle`/`yaml.load`/`node-serialize` |
| LL-XSS-005 | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, `document.write`, `|safe`/`<%- %>`/`{{{ }}}`, `mark_safe`/`Markup`/`render_template_string`, HTML responses with request data, `javascript:` URLs |
| LL-CONFIG-006 | Open CORS (Express, Flask-CORS, FastAPI, django-cors-headers, hosting headers), cookies without HttpOnly/Secure, `DEBUG=True`, `app.run(debug=True)`, `ALLOWED_HOSTS=['*']`, stack traces in responses, `verify=False`/`rejectUnauthorized:false`, CSRF exemptions |
| LL-AUTHZ-007 | Sensitive routes with no visible auth (all frameworks above), `AllowAny` on sensitive views, admin routes without a role check, records loaded by URL id without an ownership check (IDOR) |
| LL-AUTH-008 | `jwt.decode` without verification, `none`/unpinned algorithms, hardcoded or default JWT/session secrets, tokens without expiry, refresh endpoints without rotation, tokens in `localStorage`, plain-text/MD5/SHA passwords, `Math.random`/`random` for tokens |
| LL-DATA-009 | Supabase tables without RLS, `using (true)` policies, grants to `anon`, Firebase rules `if true`/test-mode, service-role/admin clients in browser code |
| LL-INPUT-010 | SSRF (server fetches user URLs), path traversal, open redirects, mass assignment (whole request body saved) |
| LL-DEPS-011 | Dependencies with known advisories (bundled list; lock-file versions preferred, ranges that already reach the fix are ignored), compromised releases, known-malicious and look-alike (typosquat / hallucinated) names, deprecated or confused packages, imports missing from package.json and the lock file, unpinned / URL / git dependencies, `--extra-index-url`, http registries, registry tokens in `.npmrc`, install scripts that download code |
| LL-INFRA-012 | Dockerfile root user / `:latest` / `curl \| sh`; Compose privileged, host network, Docker socket, database ports on all interfaces, default passwords; Kubernetes privileged pods and committed Secrets; Terraform public buckets, 0.0.0.0/0 to SSH/RDP/DB ports, public databases, encryption off; GitHub Actions script injection, `pull_request_target` checkouts, `write-all`, unpinned third-party actions; nginx `autoindex` |
| LL-MOBILE-013 | Android `debuggable`, cleartext traffic, `allowBackup`, exported components without permission, user CAs trusted; iOS `NSAllowsArbitraryLoads`; Capacitor cleartext / `allowNavigation *`; risky WebView settings; tokens in AsyncStorage / SharedPreferences / UserDefaults |
| LL-PRIV-014 | Passwords, tokens or request bodies in logs; MD5/SHA-1 for tokens and signatures; ECB, `createCipher`, DES/RC4, fixed IVs; tokens in URLs; XXE; production source maps; plain-HTTP API calls; committed databases, dumps, backups and data exports (by file name) |

Related findings are linked across files: the same secret in several files is one finding (grouped by a hash, never the value); a public env secret links to the code that reads it; an unauthenticated route links to the frontend code that calls it; a table without RLS or an open Firestore rule links to the client code that queries it; a vulnerable package links to its lock entry and import. Private key and credential files are reported by name (LL-SECRET-001 `secret-file`) without being opened.

To add a rule: create `src/scanner/rules/myRule.ts` exporting a `Rule` (unique `id`, `kinds` with explanation/fix/test text, `run(file, ctx)` returning hits, optionally `runProject(ctx)` for path-only or project-wide checks; hits can carry `related` locations and a `groupKey`), append it to `RULES` in `rules/index.ts`, and add vulnerable/safe cases to `sample-project/` and `tests/rules.test.ts`.

## Limitations

Heuristic pattern matching, not data-flow analysis: expect false positives and false negatives. Dependency checks use a small bundled advisory list because the app makes no network requests, so also run `npm audit` / `pip-audit`. Go, Ruby, PHP, Java, Kotlin, Swift and C# files are only checked for secrets, weak crypto, logging and some mobile patterns. Protections applied outside the scanned files (parent routers, gateways, hosting) are invisible, which is why such findings say "not found in scanned files" and carry lower confidence. "No longer detected" is not proof of a fix, and an empty result is not proof of security.
