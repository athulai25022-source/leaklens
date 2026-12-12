import { lineAt } from '../lex';
import type { AnalyzedFile, Rule, RuleHit, ScanContext } from '../types';
import { dedupe, isClientFile, matchAll, perScan } from './util';
import { usersOfCollection, usersOfTable } from './links';

const REFS = [
  { id: 'CWE-284', label: 'Improper Access Control' },
  { id: 'OWASP A01:2021', label: 'Broken Access Control' },
];

/**
 * Backend-as-a-service data access: Supabase Row Level Security, Firebase security rules,
 * and admin/service clients used from browser code.
 */
export const dataAccessRule: Rule = {
  id: 'LL-DATA-009',
  name: 'Database access rules (Supabase RLS, Firebase rules)',
  summary:
    'Supabase tables created without Row Level Security, policies that allow everyone, Firebase/Firestore/Storage rules open to the world, and service-role/admin database clients in browser code.',
  appliesTo: ['sql', 'rules', 'json', 'js'],
  kinds: {
    'rls-missing': {
      title: 'Supabase table without Row Level Security enabled in the migrations',
      why: 'In Supabase the browser talks to the database directly with the public anon key. Tables without Row Level Security (RLS) can be read and changed by anyone who has that key, which is every visitor to your site.',
      attackScenario: [
        'An attacker copies your Supabase URL and anon key from the site\'s JavaScript (they are public by design).',
        'They query this table directly with the Supabase client or REST API.',
        'Without RLS, they can read every row (other users\' data) and possibly insert, update or delete.',
      ],
      fix: [
        'Enable RLS: alter table <name> enable row level security;',
        'Add policies that only allow what each user should do, e.g. using (auth.uid() = user_id).',
        'Test with the anon key while signed out and as a second user.',
      ],
      secureBehaviour: 'With only the anon key, unauthenticated clients cannot read or write the table; signed-in users can only access their own rows.',
      test: 'Add a database test (e.g. pgTAP or a script using the anon key) that selects and inserts as an anonymous client and as another user, and asserts both are denied.',
      verifyHint: 'Check the Supabase dashboard (Authentication → Policies) — RLS may have been enabled there rather than in a migration file. Supabase\'s Security Advisor also reports this.',
      references: REFS,
    },
    'rls-permissive': {
      title: 'Database policy allows everyone',
      why: 'This Row Level Security policy uses a condition that is always true (or grants to anon/public), so it does not restrict access. RLS is enabled, but in effect anyone can use the table.',
      attackScenario: [
        'An attacker uses the public anon key from your site.',
        'The policy accepts every request because its condition is "true".',
        'They read or modify every row the policy covers.',
      ],
      fix: [
        'Replace using (true) / with check (true) with an ownership condition such as auth.uid() = user_id.',
        'Only keep a "true" SELECT policy for data that is genuinely public (e.g. published blog posts), never for INSERT/UPDATE/DELETE.',
      ],
      secureBehaviour: 'Policies only allow each user to access rows they own (or explicitly public rows for read).',
      test: 'Add a test that, as user B, tries to read/update user A\'s row and asserts it is denied.',
      verifyHint: 'Check whether this table is meant to be fully public (read-only public content is fine).',
      references: REFS,
    },
    'firebase-open': {
      title: 'Firebase security rules allow open access',
      why: 'These Firestore / Realtime Database / Storage rules allow reads or writes without checking the user. Firebase clients talk to the database directly, so anyone with your public config can read or overwrite this data.',
      attackScenario: [
        'An attacker takes the Firebase config from your site\'s JavaScript.',
        'They connect with the Firebase SDK or REST API without signing in (or with any account).',
        'They download the whole collection, or overwrite/delete data.',
      ],
      fix: [
        'Deny by default and grant per collection: allow read, write: if request.auth != null && request.auth.uid == userId;',
        'Remove test-mode rules (allow read, write: if true; or time-limited rules).',
        'Validate written fields with rules (request.resource.data).',
      ],
      secureBehaviour: 'Unauthenticated clients are denied; signed-in users can only access their own documents.',
      test: 'Use the Firebase emulator and @firebase/rules-unit-testing to assert unauthenticated and cross-user reads/writes fail.',
      verifyHint: 'Check that these are the rules actually deployed (firebase.json → rules file) and not an old copy.',
      references: REFS,
    },
    'admin-client-browser': {
      title: 'Admin / service-role database client used in browser code',
      why: 'This frontend code creates a database client with a service-role or admin credential. That client bypasses all Row Level Security / security rules, and its key is shipped to every visitor.',
      attackScenario: [
        'A visitor reads the service-role key from your JavaScript bundle.',
        'They create their own client with it.',
        'They have full read/write access to the whole database, ignoring every policy.',
      ],
      fix: [
        'Rotate the service-role key immediately.',
        'Use the anon key in the browser; move admin operations into a server route or Edge Function with auth checks.',
      ],
      secureBehaviour: 'The browser only uses the anon/public key; admin credentials exist only on the server.',
      test: 'Add a CI check that the client bundle does not contain "service_role" or the service key env var name.',
      verifyHint: 'Confirm whether this file is bundled for the browser (e.g. a React component or "use client" module).',
      references: REFS,
    },
  },

  run(file: AnalyzedFile, ctx: ScanContext): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;

    if (file.kind === 'sql') {
      const sqlAll = perScan(ctx, 'allSql', () => ctx.files.filter((f) => f.kind === 'sql').map((f) => f.code).join('\n').toLowerCase());
      const isSupabase = /supabase\/migrations\/|auth\.uid\(\)|auth\.users|supabase/i.test(file.path + sqlAll);
      if (isSupabase) {
        for (const m of matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?((?:"?public"?\.)?"?(\w+)"?)/gi, code)) {
          const name = m[2].toLowerCase();
          if (/^(?:schema_migrations|_prisma_migrations|spatial_ref_sys)$/.test(name) || /^(?:private|auth|storage|extensions)\./i.test(m[1])) continue;
          const re = new RegExp(`alter\\s+table\\s+(?:only\\s+)?(?:"?public"?\\.)?"?${name}"?\\s+enable\\s+row\\s+level\\s+security`, 'i');
          if (re.test(sqlAll)) continue;
          hits.push({ kind: 'rls-missing', line: lineAt(file, m.index), severity: 'critical', confidence: 'medium', detail: `Table "${name}" is created, but "enable row level security" for it was not found in the scanned SQL files.`, related: usersOfTable(ctx, name) });
        }
      }
      for (const m of matchAll(/create\s+policy\s+(?:"[^"]*"|\w+)\s+on\s+(?:"?public"?\.)?"?(\w+)"?([\s\S]*?);/gi, code)) {
        const body = m[2];
        const forWhat = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(body)?.[1]?.toLowerCase() ?? 'all';
        const always = /(?:using|with\s+check)\s*\(\s*true\s*\)/i.test(body);
        const toPublic = /\bto\s+(?:anon|public)\b/i.test(body);
        if (!always) continue;
        if (forWhat === 'select' && !toPublic) continue; // public read on purpose is common; only flag writes or explicit anon
        hits.push({
          kind: 'rls-permissive',
          line: lineAt(file, m.index),
          severity: forWhat === 'select' ? 'medium' : 'high',
          confidence: 'high',
          detail: `Policy on "${m[1]}" for ${forWhat.toUpperCase()} uses a condition that is always true${toPublic ? ' and applies to anonymous users' : ''}.`,
          related: usersOfTable(ctx, m[1]),
        });
      }
      for (const m of matchAll(/alter\s+table\s+(?:"?public"?\.)?"?(\w+)"?\s+disable\s+row\s+level\s+security/gi, code)) {
        hits.push({ kind: 'rls-missing', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', title: 'Row Level Security explicitly disabled', detail: `RLS is disabled for "${m[1]}".`, related: usersOfTable(ctx, m[1]) });
      }
      for (const m of matchAll(/grant\s+(?:all|insert|update|delete)[\w\s,]*\s+on\s+(?:table\s+)?[\w."]+\s+to\s+anon\b/gi, code)) {
        hits.push({ kind: 'rls-permissive', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'Write privileges are granted to the anon role; make sure RLS policies restrict them.' });
      }
    }

    if (file.kind === 'rules') {
      /** Collection governed by the rule at `i`: the innermost `match /name/{id}` before it, or "*" for wildcards. */
      const collectionAt = (i: number) => {
        const matches = [...code.slice(0, i).matchAll(/match\s+\/([\w-]+|\{[^}]+\})(?:\/\{[^}]*\})?/g)].map((x) => x[1]).filter((n) => n !== 'databases' && !/^\{database\}$/.test(n));
        const last = matches[matches.length - 1];
        return !last || last.startsWith('{') ? '*' : last;
      };
      const firestoreLinks = (i: number) => usersOfCollection(ctx, collectionAt(i));
      for (const m of matchAll(/allow\s+([\w\s,]+?)\s*:\s*if\s+true\s*;?|allow\s+([\w\s,]+?)\s*;/g, code)) {
        const ops = (m[1] ?? m[2]).trim();
        const write = /write|create|update|delete/.test(ops);
        hits.push({ kind: 'firebase-open', line: lineAt(file, m.index), severity: write ? 'critical' : 'high', confidence: 'high', detail: `"allow ${ops}" has no condition (or "if true"), so anyone can ${write ? 'change' : 'read'} this data.`, related: firestoreLinks(m.index) });
      }
      for (const m of matchAll(/allow\s+([\w\s,]+?)\s*:\s*if\s+request\.time\s*<\s*timestamp\.date/g, code)) {
        hits.push({ kind: 'firebase-open', line: lineAt(file, m.index), severity: 'critical', confidence: 'high', title: 'Firebase test-mode rules (open until a date)', detail: `"allow ${m[1].trim()}" is open to everyone until a fixed date (Firebase "test mode").`, related: firestoreLinks(m.index) });
      }
      for (const m of matchAll(/allow\s+([\w\s,]+?)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;/g, code)) {
        if (!/match\s+\/\{document=\*\*\}|\/\{\w+=\*\*\}/.test(code.slice(Math.max(0, m.index - 200), m.index))) continue;
        hits.push({ kind: 'firebase-open', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', title: 'Any signed-in user can access all documents', detail: 'A wildcard match allows any signed-in user to access every document, including other users\' data.', related: firestoreLinks(m.index) });
      }
    }

    if (file.kind === 'json' && /(?:^|\/)database\.rules\.json$|(?:^|\/)firebase.*rules.*\.json$/.test(file.path)) {
      for (const m of matchAll(/"\.(read|write)"\s*:\s*(?:true|"true")/g, file.content)) {
        hits.push({ kind: 'firebase-open', line: lineAt(file, m.index), severity: m[1] === 'write' ? 'critical' : 'high', confidence: 'high', detail: `Realtime Database rule ".${m[1]}": true lets anyone ${m[1]} this path.` });
      }
    }

    if (file.kind === 'js' && isClientFile(file)) {
      for (const m of matchAll(/createClient\s*\([^)]*(?:SERVICE_ROLE|service_role|SERVICE_KEY|serviceRole)[^)]*\)|firebase-admin|initializeApp\s*\(\s*\{[^}]*credential\s*:\s*(?:admin\.)?credential\.cert/g, code)) {
        hits.push({ kind: 'admin-client-browser', line: lineAt(file, m.index), severity: 'critical', confidence: 'medium', detail: 'A service-role / admin database client is created in a file that looks like browser code.' });
      }
    }
    return dedupe(hits);
  },
};
