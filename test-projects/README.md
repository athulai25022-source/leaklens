# LeakLens test projects

All secrets here are FAKE. Never deploy any of this code.

| Folder | What it is | Upload it to |
|---|---|---|
| `shopfast-api/` | Express + Postgres API with issues for the original 7 rules, plus `node_modules/`, `dist/`, an image and docs that must be skipped | Overview (new scan) |
| `shopfast-api-fixed/` | Same project after a partial fix: most issues fixed, some left, one new issue, `.env` removed. See `FIX_NOTES.md` | Fix Verification, after scanning `shopfast-api` |
| `nextjs-dashboard/` | Next.js App Router + `pages/api` routes, client components, `NEXT_PUBLIC_` secrets, `.next/` build output | Overview |
| `vibe-ai-saas/` | Python **FastAPI** backend + React/Vite frontend + **Supabase** migrations: ~35 planted issues across all 10 rules: OpenAI key in `VITE_` var and `dangerouslyAllowBrowser`, Supabase service_role key, AI/login/signup/checkout endpoints without rate limits, `%`-formatted SQL, `shell=True`, IDOR, admin route without role check, weak JWT fallback secret, no `exp`, 365-day refresh token, unpinned `jwt.decode`, SHA-256 passwords, `random` OTPs, tokens in localStorage, table without RLS, `with check (true)` for anon, SSRF, path traversal, `|safe` | Overview |
| `django-shop/` | **Django + DRF** store: `django-insecure` SECRET_KEY, `DEBUG=True`, `ALLOWED_HOSTS=['*']`, open CORS, DB/email passwords, `.format()` SQL, `mark_safe`, `@csrf_exempt`, open redirect, IDOR on `pk`, `AllowAny` admin view, `yaml.load`, `{% autoescape off %}` (exactly 15 findings) | Overview |
| `fullstack-platform/` | Express + React + Supabase + Firebase + Capacitor/Android/iOS + Docker/Compose/Kubernetes/Terraform/GitHub Actions/nginx + a Go service: vulnerable, compromised, malicious, look-alike and deprecated packages; Dockerfile/Compose/K8s/Terraform/workflow misconfigurations; debuggable Android build, cleartext traffic, exported provider; AsyncStorage token; fixed IV, MD5 token signature, logged request body; committed `.sqlite`, `.pem` and customer export; plus cross-file links (admin route ↔ frontend fetch, RLS table ↔ `supabase.from`, Firestore rule ↔ collection, same Stripe key in two files) | Overview |
| `edge-cases/` | `should-skip/` (empty, huge, binary, minified, .d.ts, XML; the lock file and Ruby file are now scanned), `traps-should-not-flag/` (safe code that looks scary: expect 0 findings), `tricky-should-flag/`, deep paths, CRLF+BOM, spaces in file names | Overview |

Expected results are asserted in `tests/test-projects.test.ts` (`npm test`).
Approximate counts: shopfast-api ≈ 37 possible issues, nextjs-dashboard ≈ 17, edge-cases 7.
Rescan shopfast-api → shopfast-api-fixed: ~18 no longer detected, ~11 still present, 1 new, 5 file not in rescan.
