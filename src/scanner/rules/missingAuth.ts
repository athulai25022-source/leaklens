import type { AnalyzedFile, Rule, RuleHit, ScanContext } from '../types';
import { callArgs } from '../lex';
import { endpointsOf, matchPath } from './endpoints';
import { callersOfRoute } from './links';
import { dedupe, matchAll, perScan } from './util';

const SENSITIVE =
  /(?:^|\/)(admin|users?|accounts?|billing|payments?|orders?|settings|profile|internal|invoices?|customers?|export|uploads?|api-?keys|secrets?|tokens|dashboard|members|roles|permissions|transfers?|withdraw\w*|credentials|reports?|delete)(?:\/|$|:|\?|\.)/i;
const PUBLIC =
  /(?:^|\/)(?:log-?in|sign-?in|sign-?up|register|log-?out|forgot\w*|reset-password|verify-email|health\w*|status|webhooks?|callback|public|oauth|auth\/callback)(?:\/|$)/i;
const HIGH_IMPACT = /admin|billing|payments?|secrets?|api-?keys|credentials|delete|withdraw|transfers?|roles|permissions|internal/i;

/** References suggesting an authentication/authorization check. */
export const AUTH_CHECK =
  /\b(?:requireAuth\w*|isAuth\w*|ensureAuth\w*|ensureLogged\w*|requireUser|requireLogin|loggedIn|isLoggedIn|verifyToken|verifyJwt|verifyJWT|checkJwt|jwtCheck|expressjwt|expressJwt|authenticate\w*|authMiddleware|authGuard|authorize\w*|protect\w*|guard\w*|requireAdmin|isAdmin|adminOnly|withAuth|requireRole|checkRole|hasRole|hasPermission|can\w*Permission|getServerSession|getSession|currentUser|clerkMiddleware|withClerk|getAuth|validateSession|requireSession|ensureUser)\b|\bpassport\s*\.\s*authenticate|\bauth\s*\(|\bauth\s*,|\bauth\s*\)|\breq\s*\.\s*(?:user|auth|session\s*\.\s*(?:user|userId))\b|\bctx\s*\.\s*state\s*\.\s*user\b|\bjwt\s*\.\s*verify\b|supabase\s*\.\s*auth\s*\.\s*getUser|auth\s*\(\s*\)\s*\.\s*(?:userId|protect)|\bcontext\s*\.\s*auth\b|verifyIdToken|locals\s*\.\s*(?:user|session|auth)|event\s*\.\s*context\s*\.\s*(?:user|auth)|requireUserSession|getUserSession|serverSupabaseUser|getToken\s*\(|\b(?:login_required|permission_required|user_passes_test|staff_member_required|superuser_required|jwt_required|token_required|auth_required|admin_required|roles_required|roles_accepted|fresh_jwt_required|verify_jwt_in_request|get_jwt_identity|get_current_user|get_current_active_user|current_active_user|current_user|require_user|require_auth|requires_auth|verify_token|LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|IsAuthenticated|IsAdminUser|IsAuthenticatedOrReadOnly|DjangoModelPermissions|HTTPBearer|OAuth2PasswordBearer|APIKeyHeader|Security)\b|request\s*\.\s*user\s*\.\s*is_(?:authenticated|staff|superuser)|\bDepends\s*\(\s*(?:get_)?(?:current_)?(?:active_)?(?:user|admin|auth\w*|verify\w*|require\w*)/;

const ROLE_CHECK = /\b(?:requireAdmin|isAdmin|adminOnly|requireRole|checkRole|hasRole|hasPermission|roles?\s*(?:===|==|!==|!=|\.includes|in\b)|is_staff|is_superuser|is_admin|IsAdminUser|staff_member_required|permission_required|admin_required|roles_required|role\s*[!=]==?\s*['"]admin)/;

export const missingAuthRule: Rule = {
  id: 'LL-AUTHZ-007',
  name: 'Sensitive routes without visible authentication',
  summary: 'Admin, user, billing and similar routes (Express, Next.js, SvelteKit, Nuxt, Supabase/Firebase functions, Flask, FastAPI, Django) with no visible authentication; admin routes without a role check; records loaded by URL id without an ownership check.',
  appliesTo: ['js', 'py'],
  kinds: {
    'route-no-auth': {
      title: 'Sensitive route with no visible authentication check',
      why:
        'This route name suggests it handles sensitive data or actions, but no authentication or authorization check was found for it in the scanned files. If none exists, anyone who knows the URL could call it. The check may exist elsewhere (a parent router, global middleware, gateway or framework config).',
      attackScenario: [
        'Someone discovers the route URL, for example from frontend code or by guessing common paths.',
        'They call it directly without signing in, or as a user who should not have access.',
        'If no check exists, they can read or change data the route manages.',
      ],
      fix: [
        'Add your app\'s authentication middleware to this route (or to the router that contains it).',
        'Inside the handler, check that the signed-in user is allowed to access the specific resource (ownership or role), not just that they are signed in.',
        'Return 401 for unauthenticated requests and 403 for authenticated users without permission.',
      ],
      secureBehaviour:
        'Requests without a valid session/token get HTTP 401; signed-in users without permission for this resource get HTTP 403; authorized users behave exactly as before.',
      test:
        'Add integration tests calling this route (1) with no credentials, expecting 401, (2) as a user who does not own / is not allowed to access the resource, expecting 403, and (3) as an authorized user, expecting the current successful response.',
      verifyHint:
        'Check whether authentication is applied where this router is mounted (e.g. app.use("/admin", requireAuth, router)), in global middleware, Next.js middleware.ts, or an API gateway.',
      references: [
        { id: 'CWE-306', label: 'Missing Authentication for Critical Function' },
        { id: 'OWASP API1:2023', label: 'Broken Object Level Authorization' },
        { id: 'OWASP A01:2021', label: 'Broken Access Control' },
      ],
    },
    'admin-no-role': {
      title: 'Admin route checks sign-in but no visible admin role check',
      why: 'This admin route requires a signed-in user, but no role/permission check was found. If that is true, any registered user (and sign-up is often open) can use admin features.',
      attackScenario: [
        'An attacker creates a normal account.',
        'They call the admin endpoint with their own valid session.',
        'Because only "is signed in" is checked, they can perform admin actions.',
      ],
      fix: [
        'Add a role/permission check (e.g. requireAdmin, user.role === "admin", is_staff, IsAdminUser) to this route or its router.',
        'Store roles server-side (database / custom claims), never trust a role sent by the client.',
      ],
      secureBehaviour: 'Signed-in non-admin users get HTTP 403 on admin routes; admins behave as before.',
      test: 'Add a test that calls this route as a signed-in non-admin user and expects 403, and as an admin expecting the current response.',
      verifyHint: 'Check whether a role check happens in the router mount, middleware, or a helper called inside the handler.',
      references: [
        { id: 'CWE-285', label: 'Improper Authorization' },
        { id: 'OWASP API5:2023', label: 'Broken Function Level Authorization' },
      ],
    },
    'idor': {
      title: 'Record loaded by URL id without a visible ownership check',
      why: 'This handler loads a record using the id from the URL, but no check that the record belongs to the signed-in user was found. Users may be able to view or change other people\'s data by changing the id (IDOR).',
      attackScenario: [
        'A signed-in user notices their own record id in a URL or API call.',
        'They change it to another id.',
        'If ownership is not checked, they receive or modify someone else\'s record.',
      ],
      fix: [
        'Include the current user in the query (e.g. where: { id, userId: session.user.id } / .filter(id=pk, owner=request.user)).',
        'Or load the record and return 404/403 if its owner is not the current user.',
        'With Supabase, enforce this with Row Level Security policies using auth.uid().',
      ],
      secureBehaviour: 'Requesting another user\'s record id returns 404 or 403; requesting your own works as before.',
      test: 'Add a test with two users: user A requests user B\'s record id and gets 404/403; user A requesting their own record still works.',
      verifyHint: 'Check whether ownership is enforced in a helper, the ORM scope, or database policies (RLS). Public records (e.g. blog posts) are fine.',
      references: [
        { id: 'CWE-639', label: 'Authorization Bypass Through User-Controlled Key' },
        { id: 'OWASP API1:2023', label: 'Broken Object Level Authorization' },
      ],
    },
  },

  run(file: AnalyzedFile, ctx: ScanContext): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;
    const eps = endpointsOf(file);
    if (eps.length === 0) return hits;

    // File-level protection: router.use(requireAuth), Flask before_request, Blueprint-wide checks.
    let fileLevelAuth = false;
    if (file.kind === 'js') {
      for (const m of matchAll(/\b\w+\s*\.\s*use\s*\(/g, code)) {
        const args = callArgs(file, m.index + m[0].length - 1) ?? '';
        if (AUTH_CHECK.test(args)) fileLevelAuth = true;
      }
    } else {
      const br = /@\w+\.before(?:_app)?_request[\s\S]{0,400}/.exec(code);
      if (br && AUTH_CHECK.test(br[0])) fileLevelAuth = true;
      if (/APIRouter\s*\([^)]*dependencies\s*=\s*\[[^\]]*Depends/.test(code) || /FastAPI\s*\([^)]*dependencies\s*=/.test(code)) fileLevelAuth = true;
      if (/DEFAULT_PERMISSION_CLASSES[^\]]*IsAuthenticated/.test(code)) fileLevelAuth = true;
    }
    const fileRoleCheck = ROLE_CHECK.test(code);

    const authFiles = () => perScan(ctx, 'authFiles', () => new Set(ctx.files.filter((f) => (f.kind === 'js' || f.kind === 'py') && AUTH_CHECK.test(f.code)).map((f) => f.path)));
    const projectHasAuthOutside = () => [...authFiles()].some((p) => p !== file.path);
    const hasMiddleware = () =>
      perScan(ctx, 'globalMiddleware', () =>
        ctx.files.some((f) => /(?:^|\/)(?:src\/)?middleware\.[jt]s$|(?:^|\/)server\/middleware\/|hooks\.server\.[jt]s$/.test(f.path) || (f.kind === 'py' && /DEFAULT_PERMISSION_CLASSES[^\]]*IsAuthenticated/.test(f.code))),
      );
    const defaultDrfAuth = () => perScan(ctx, 'drfDefaultAuth', () => ctx.files.some((f) => /DEFAULT_PERMISSION_CLASSES[^\]]*IsAuthenticated/.test(f.code)));

    for (const e of eps) {
      const path = matchPath(e.path);
      const explicitAllowAny = /AllowAny|@csrf_exempt\s*\n\s*@?\s*permission_classes\(\s*\[\s*AllowAny/.test(e.guards);
      const sensitive = SENSITIVE.test(path) || (e.framework === 'django' && SENSITIVE.test('/' + e.path.toLowerCase()));
      if (!sensitive || PUBLIC.test(path)) continue;
      // per-route guard or check inside the handler
      const guarded = !explicitAllowAny && (AUTH_CHECK.test(e.guards) || AUTH_CHECK.test(e.framework === 'express' ? e.guards : e.body) || e.guards === 'onCall' && /context\.auth|request\.auth/.test(e.body));
      const high = HIGH_IMPACT.test(path);

      if (guarded || (fileLevelAuth && !explicitAllowAny)) {
        // Authenticated, but admin routes should also check a role.
        if (/(?:^|\/)admin(?:\/|$)/.test(path) && !ROLE_CHECK.test(e.guards) && !ROLE_CHECK.test(e.body) && !fileRoleCheck) {
          hits.push({
            kind: 'admin-no-role',
            line: e.line,
            severity: 'high',
            confidence: 'low',
            detail: `${e.method === 'any' ? 'Handler' : e.method.toUpperCase()} ${e.path}: a sign-in check was found, but no admin/role check was found for this admin route.`,
            related: callersOfRoute(ctx, e.path, file.path),
          });
        }
        continue;
      }
      if (e.framework === 'django' && defaultDrfAuth() && !explicitAllowAny && /ViewSet|APIView|api_view/.test(e.guards)) continue;

      const elsewhere = projectHasAuthOutside();
      const mw = (e.framework === 'next' || e.framework === 'sveltekit' || e.framework === 'nuxt') && hasMiddleware();
      hits.push({
        kind: 'route-no-auth',
        line: e.line,
        severity: explicitAllowAny && high ? 'critical' : high ? 'high' : 'medium',
        confidence: explicitAllowAny ? 'high' : mw || elsewhere ? 'low' : 'medium',
        detail:
          `${e.method === 'any' ? 'Handler' : e.method.toUpperCase()} ${e.path} (${e.framework}): ` +
          (explicitAllowAny
            ? 'this view explicitly allows anyone (AllowAny).'
            : 'no authentication or authorization check was found on this route or in this file.') +
          (mw ? ' A global middleware file exists and may protect it.' : elsewhere && !explicitAllowAny ? (e.framework === 'express' ? ' Auth-related code exists in other scanned files, so it may be applied where this router is mounted.' : ' Auth-related code exists in other scanned files; check whether a shared helper, decorator or middleware covers this route.') : ''),
        related: callersOfRoute(ctx, e.path, file.path),
      });
    }

    // IDOR: record fetched by an id from the URL with no reference to the current user.
    for (const e of eps) {
      if (!/[:{<\[](?:\w+:)?\w*(?:id|pk|uuid)\w*[}>\]]?|\/\[\w+\]/i.test(e.path)) continue;
      const usesId = /(?:findById|findUnique|findOne|findFirst|get_object_or_404|\.get\s*\(\s*(?:id|pk)\s*=|\.filter\s*\(\s*(?:id|pk)\s*=|\.eq\s*\(\s*['"]id['"]|where\s*:\s*\{\s*id\b|query\s*\.\s*get\s*\(|WHERE\s+(?:\w+\.)?id\s*=\s*(?:%s|\?|\$1|:\w+|\$\{))/i.test(e.body);
      if (!usesId) continue;
      const ownership = /(?:userId|user_id|ownerId|owner_id|owner|authorId|author_id|createdBy|created_by|tenantId|tenant_id|orgId|org_id)\b|req\.user|request\.user|current_user|session\.user|auth\.uid/.test(e.body) || ROLE_CHECK.test(e.body);
      if (ownership) continue;
      hits.push({
        kind: 'idor',
        line: e.line,
        severity: 'medium',
        confidence: 'low',
        detail: `${e.method === 'any' ? 'Handler' : e.method.toUpperCase()} ${e.path}: a record is loaded by the id in the URL, but no check against the signed-in user (owner/tenant) was found in the handler.`,
        related: callersOfRoute(ctx, e.path, file.path),
      });
    }
    return dedupe(hits);
  },
};
