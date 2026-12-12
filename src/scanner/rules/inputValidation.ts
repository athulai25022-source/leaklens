import { callArgs, lineAt } from '../lex';
import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { dedupe, matchAll } from './util';

/** Request data in JS or Python, narrower than USER_INPUT (no generic "input"/"args"). */
const REQ =
  /\b(?:req|request|ctx\.request|event)\s*\.\s*(?:body|query|params|headers)\b|\bsearchParams\s*\.\s*get\b|\brequest\s*\.\s*(?:args|form|json|values|data|GET|POST|query_params|path_params|get_json\s*\(\s*\))\b|\bformData\s*\.\s*get\b/;

const VALIDATED = /allow(?:ed)?[_-]?(?:list|hosts?|domains?|urls?)|whitelist|ALLOWED_|isAllowed|is_allowed|startsWith\s*\(\s*['"`]\/['"`]|url_has_allowed_host_and_scheme|is_safe_url|safe_join|basename|path\.normalize[\s\S]{0,80}startsWith|resolve[\s\S]{0,80}startsWith|\.pick\s*\(|z\.object|Joi\.|pydantic|BaseModel|serializer|fields\s*=/;

export const inputValidationRule: Rule = {
  id: 'LL-INPUT-010',
  name: 'Unvalidated input in URLs, file paths, redirects and records',
  summary: 'Server-side requests to user-supplied URLs (SSRF), file paths from user input (path traversal), redirects to user-supplied URLs, and whole request bodies saved to the database (mass assignment).',
  appliesTo: ['js', 'py'],
  kinds: {
    ssrf: {
      title: 'Possible SSRF: server fetches a URL supplied by the user',
      why: 'The server makes an HTTP request to a URL that comes from the request. An attacker can point it at internal services (cloud metadata, databases, admin panels) that are not reachable from the internet, and read the responses through your server.',
      attackScenario: [
        'An attacker sends a URL that points to an internal address instead of a normal website.',
        'Your server makes the request from inside your network or cloud account.',
        'Internal data, such as cloud credentials from the metadata service, is returned to the attacker.',
      ],
      fix: [
        'Only allow specific hosts (allow-list) and https URLs; parse with new URL() / urllib.parse and check the hostname.',
        'Block private, loopback and link-local IP ranges after DNS resolution, and disable redirects or re-check each hop.',
        'If you only need certain providers, map an id to a fixed URL instead of accepting URLs.',
      ],
      secureBehaviour: 'Requests to hosts outside the allow-list or to private IP ranges are rejected with 400 before any outbound request is made.',
      test: 'Add tests that submit an internal URL (e.g. http://127.0.0.1/ and the cloud metadata address) and an unlisted host, asserting 400 and that no outbound request was made (mock fetch/requests).',
      verifyHint: 'Check whether the URL is validated against an allow-list before this call (possibly in another function).',
      references: [{ id: 'CWE-918', label: 'Server-Side Request Forgery (SSRF)' }, { id: 'OWASP A10:2021', label: 'Server-Side Request Forgery' }],
    },
    'path-traversal': {
      title: 'Possible path traversal: file path built from user input',
      why: 'A file is read, written or sent using a path that includes request data. Sequences like ../ can escape the intended folder and reach other files on the server, such as .env or source code.',
      attackScenario: [
        'An attacker supplies a file name containing ../ segments.',
        'The server joins it into a path and opens that file.',
        'Files outside the intended folder are read or overwritten.',
      ],
      fix: [
        'Use only the base name (path.basename / os.path.basename) or map ids to known files.',
        'Resolve the final path and check it stays inside the intended directory (resolved.startsWith(baseDir + path.sep)); in Flask use send_from_directory / safe_join.',
        'For sendFile, pass the root option and a validated relative name.',
      ],
      secureBehaviour: 'Requests for paths outside the allowed directory are rejected; only intended files can be accessed.',
      test: 'Add a test requesting a name containing ../ segments and an absolute path, asserting 400/404 and that no file outside the folder is read.',
      verifyHint: 'Check whether the value is validated or reduced to a base name before use.',
      references: [{ id: 'CWE-22', label: 'Path Traversal' }],
    },
    'open-redirect': {
      title: 'Possible open redirect: redirect target taken from the request',
      why: 'The app redirects to a URL from the request (e.g. ?next= or ?redirect=). Attackers can send links on your trusted domain that bounce users to a phishing site, or leak OAuth codes/tokens.',
      attackScenario: [
        'An attacker sends a link to your real login page with a redirect parameter pointing to their site.',
        'The user signs in on your genuine site and is redirected.',
        'They land on a look-alike page that asks for their password again or captures tokens.',
      ],
      fix: [
        'Only allow relative paths that start with a single "/" (not "//"), or check the host against an allow-list.',
        'Django: url_has_allowed_host_and_scheme; otherwise parse with new URL(value, base) and compare origins.',
      ],
      secureBehaviour: 'Redirects only go to your own paths or allow-listed hosts; anything else goes to a default page.',
      test: 'Add tests with redirect values pointing to an external host and a protocol-relative URL, asserting the response redirects to the safe default.',
      verifyHint: 'Check whether the value is validated before the redirect.',
      references: [{ id: 'CWE-601', label: 'Open Redirect' }],
    },
    'mass-assignment': {
      title: 'Possible mass assignment: whole request body saved to the database',
      why: 'The entire request body is passed to a create/update call. A user can add extra fields the form does not show, such as role, isAdmin, credits or userId, and the database will save them.',
      attackScenario: [
        'An attacker inspects the normal request and adds a field like role or isAdmin to the body.',
        'The server passes the whole body to the database update.',
        'The attacker gives themselves admin rights or changes another user\'s ownership fields.',
      ],
      fix: [
        'Validate the body with a schema (zod, joi, pydantic, DRF serializer with explicit fields) and only save the allowed fields.',
        'Set ownership fields (userId) from the session, never from the body.',
      ],
      secureBehaviour: 'Only explicitly allowed fields are written; unexpected fields such as role are ignored or rejected.',
      test: 'Add a test that sends the normal payload plus "role": "admin" and asserts the saved record\'s role is unchanged.',
      verifyHint: 'Check whether the body was validated/stripped by middleware or a schema before this call.',
      references: [{ id: 'CWE-915', label: 'Improperly Controlled Modification of Dynamically-Determined Object Attributes' }, { id: 'OWASP API3:2023', label: 'Broken Object Property Level Authorization' }],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;
    const fileValidates = VALIDATED.test(code);
    const conf = (): RuleHit['confidence'] => (fileValidates ? 'low' : 'medium');

    const sinks =
      file.kind === 'py'
        ? {
            ssrf: /\b(?:requests|httpx|session|client|aiohttp\.ClientSession\(\))\s*\.\s*(?:get|post|put|request|head)\s*\(|\burllib\.request\.urlopen\s*\(|\burlopen\s*\(/g,
            path: /\b(?:open|send_file|FileResponse|os\.remove|os\.unlink|shutil\.rmtree|Path)\s*\(/g,
            redirect: /\b(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\(/g,
          }
        : {
            ssrf: /\b(?:fetch|axios(?:\s*\.\s*(?:get|post|put|request))?|got|needle|superagent\s*\.\s*get|https?\s*\.\s*(?:get|request))\s*\(/g,
            path: /\b(?:fs(?:\.promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|appendFile)|res\s*\.\s*(?:sendFile|download)|path\s*\.\s*(?:join|resolve))\s*\(/g,
            redirect: /\b(?:res|reply|ctx)\s*\.\s*redirect\s*\(|\bredirect\s*\(|NextResponse\s*\.\s*redirect\s*\(/g,
          };

    for (const m of matchAll(sinks.ssrf, code)) {
      const args = (callArgs(file, m.index + m[0].length - 1) ?? '').split(/,\s*(?:\{|headers|method|data|json|timeout)/)[0];
      if (!REQ.test(args)) continue;
      if (/^\s*['"`]https?:\/\/[^'"`$]+\/|^\s*f?["']https?:\/\/[^"'{]+\//.test(args)) continue; // fixed host, user part in path
      hits.push({ kind: 'ssrf', line: lineAt(file, m.index), severity: 'high', confidence: conf(), detail: 'An outbound HTTP request uses a URL taken from the request.' });
    }
    for (const m of matchAll(sinks.path, code)) {
      const args = callArgs(file, m.index + m[0].length - 1) ?? '';
      if (!REQ.test(args)) continue;
      if (/basename|safe_join|secure_filename|\broot\s*:/.test(args)) continue;
      hits.push({ kind: 'path-traversal', line: lineAt(file, m.index), severity: 'high', confidence: conf(), detail: 'A file path is built from request data.' });
    }
    for (const m of matchAll(sinks.redirect, code)) {
      const args = callArgs(file, m.index + m[0].length - 1) ?? '';
      if (!REQ.test(args) && !/\b(?:next|returnTo|return_to|redirect(?:_?(?:to|url|uri))?|callbackUrl|continue)\b/i.test(args)) continue;
      if (!REQ.test(args) && !REQ.test(code.slice(Math.max(0, m.index - 300), m.index))) continue;
      if (/startsWith\s*\(\s*['"`]\/|url_has_allowed_host_and_scheme|is_safe_url|isSafe|allowed/i.test(code.slice(Math.max(0, m.index - 300), m.index + args.length))) continue;
      hits.push({ kind: 'open-redirect', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'A redirect target comes from the request without a visible check that it stays on your site.' });
    }
    // Mass assignment
    const mass =
      file.kind === 'py'
        ? /\b\w+\s*\(\s*\*\*\s*(?:request\s*\.\s*(?:json|get_json\s*\(\s*\)|data|POST|form)|data|payload|body)\s*\)|\.objects\s*\.\s*(?:create|update)\s*\(\s*\*\*\s*request\s*\.\s*(?:data|POST|json)|setattr\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*(?=[^\n]*\n?[^\n]*request)/g
        : /\.\s*(?:create|update|updateOne|findByIdAndUpdate|findOneAndUpdate|insert|upsert|save|build|set)\s*\(\s*(?:\{\s*(?:data\s*:\s*)?)?(?:req|request|ctx\.request)\s*\.\s*body\s*[,)}]|\{\s*\.\.\.\s*req\s*\.\s*body\s*\}|Object\s*\.\s*assign\s*\(\s*\w+\s*,\s*req\s*\.\s*body\s*\)/g;
    for (const m of matchAll(mass, code)) {
      const near = code.slice(Math.max(0, m.index - 400), m.index);
      if (/\.parse\s*\(\s*req\.body|validate|schema|serializer|BaseModel|pick\s*\(/i.test(near)) continue;
      hits.push({ kind: 'mass-assignment', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: 'The whole request body is used for a create/update without selecting allowed fields.' });
    }
    return dedupe(hits);
  },
};
