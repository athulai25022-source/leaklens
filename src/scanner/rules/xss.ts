import { callArgs, lineAt, literalAtOrAfter, matchBracket } from '../lex';
import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { dedupe, hit, isConcatenated, matchAll, USER_INPUT } from './util';

const SANITIZED = /DOMPurify|\bsanitize\w*\s*\(|sanitizeHtml|\bpurify\b|\bxss\s*\(|escapeHtml|\bescape\w*\s*\(|he\.encode|marked\.parseInline/i;

const XSS_REFS = [
  { id: 'CWE-79', label: 'Cross-site Scripting (XSS)' },
  { id: 'OWASP A03:2021', label: 'Injection' },
];

const COMMON = {
  attackScenario: [
    'An attacker gets content containing HTML/script markup into a value this code renders (for example a profile field, comment or URL parameter).',
    'The page inserts that content as HTML instead of plain text.',
    'Script runs in other users\' browsers with their session, so it can act as them or read what they see.',
  ],
  fix: [
    'Render untrusted values as text (React: {value}; DOM: textContent) instead of HTML.',
    'If HTML is genuinely required, sanitize it with a well-maintained sanitizer such as DOMPurify immediately before rendering.',
    'Consider a Content-Security-Policy as defence in depth.',
  ],
  secureBehaviour:
    'Untrusted content is displayed as text, or passed through an HTML sanitizer, so markup like <script> or event-handler attributes never executes.',
  test:
    'Add a test that renders this component/path with a value containing HTML markup such as an <img> tag with an onerror attribute, and assert the output contains it as escaped text (or with the dangerous attribute removed), not as an active element.',
  verifyHint:
    'Check where the rendered value comes from. If it is a constant or already sanitized earlier (outside this snippet), the risk may be low.',
  references: XSS_REFS,
};

export const xssRule: Rule = {
  id: 'LL-XSS-005',
  name: 'Unsafe HTML rendering',
  summary: 'dangerouslySetInnerHTML, innerHTML, v-html, {@html}, document.write, unescaped template output (|safe, <%- %>, {{{ }}}), mark_safe/Markup, render_template_string and HTML responses built from request data; javascript: URLs.',
  appliesTo: ['js', 'py', 'template'],
  kinds: {
    'react-dangerous-html': {
      title: 'Possible XSS: dangerouslySetInnerHTML with unsanitized value',
      why: 'dangerouslySetInnerHTML inserts a string as raw HTML. If the string can contain user-provided content and is not sanitized, a malicious user can make script run in other users\' browsers.',
      ...COMMON,
    },
    'dom-html-sink': {
      title: 'Possible XSS: HTML inserted into the page from a variable',
      why: 'Setting innerHTML/outerHTML, calling insertAdjacentHTML or document.write with a variable inserts it as raw HTML. If that value can contain user-provided content, script can run in other users\' browsers.',
      ...COMMON,
    },
    'server-html': {
      title: 'Possible reflected XSS: HTML response built from request data',
      why: 'This server response builds HTML by inserting request data directly. Anyone who can get a victim to open a crafted link may make script run in the victim\'s browser on your site.',
      ...COMMON,
      fix: [
        'HTML-escape request values before inserting them into HTML, or render through a template engine with auto-escaping enabled.',
        'Return JSON for API responses instead of HTML strings.',
      ],
    },

    'template-unescaped': {
      title: 'Possible XSS: template output with auto-escaping turned off',
      why: 'Template engines escape values by default. This template turns that off (|safe, autoescape off, <%- %>, {{{ }}}, v-html, {@html}). If the value can contain user-provided content, script can run in other users\' browsers.',
      ...COMMON,
      fix: [
        'Use the normal escaped output ({{ value }}, <%= %>, {{ }}) for anything that can contain user content.',
        'If you really need HTML, sanitize it on the server (bleach / nh3 in Python, DOMPurify / sanitize-html in JS) right before rendering.',
      ],
    },
    'python-mark-safe': {
      title: 'Possible XSS: value marked as safe HTML in Python',
      why: 'mark_safe / Markup / format_html with pre-built strings / render_template_string tell the framework the text is trusted HTML, so it is not escaped. If it contains user input, script can run in other users\' browsers. render_template_string with user input can even allow server-side template injection.',
      ...COMMON,
      fix: [
        'Let the template engine escape values: pass them as template variables instead of building HTML strings.',
        'Use format_html("<b>{}</b>", value) (Django) or markupsafe.escape(value), never mark_safe on user input.',
        'Never pass user input as the template source of render_template_string.',
      ],
    },
    'javascript-url': {
      title: 'Possible XSS: link or redirect URL taken from user data',
      why: 'A URL from user data is used in href/src or window.location. A javascript: URL runs script when clicked or navigated to.',
      ...COMMON,
      fix: ['Allow only http(s) URLs (parse with new URL() and check protocol), or only relative paths for redirects.'],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    if (file.kind === 'py') return runPython(file);
    if (file.kind === 'template') return runTemplate(file);
    const hits: RuleHit[] = [];
    const code = file.code;

    for (const m of matchAll(/dangerouslySetInnerHTML\s*=\s*\{/g, code)) {
      const open = m.index + m[0].length - 1;
      const close = matchBracket(file, open);
      const expr = close === -1 ? code.slice(open, open + 300) : code.slice(open, close + 1);
      const value = /__html\s*:\s*([\s\S]*)\}\s*\}\s*$/.exec(expr)?.[1] ?? expr;
      if (SANITIZED.test(value)) continue;
      const lit = literalAtOrAfter(file, open + expr.indexOf(value));
      if (lit && !lit.interpolated && /^\s*(["'`])[\s\S]*\1\s*$/.test(value)) continue; // constant HTML
      hits.push(
        hit(file, m.index, {
          kind: 'react-dangerous-html',
          severity: USER_INPUT.test(value) ? 'high' : 'medium',
          confidence: 'medium',
          detail: 'dangerouslySetInnerHTML renders a value with no sanitizer visible at this location.',
        }),
      );
    }

    for (const m of matchAll(/\.(innerHTML|outerHTML)\s*(\+?=)(?!=)/g, code)) {
      const rhsStart = m.index + m[0].length;
      const eol = code.indexOf('\n', rhsStart);
      const rhs = code.slice(rhsStart, eol === -1 ? undefined : eol);
      if (SANITIZED.test(rhs)) continue;
      const lit = literalAtOrAfter(file, rhsStart);
      if (lit && !lit.interpolated && !isConcatenated(file, lit.start, lit.end)) continue; // constant string
      hits.push(
        hit(file, m.index, {
          kind: 'dom-html-sink',
          severity: USER_INPUT.test(rhs) ? 'high' : 'medium',
          confidence: 'medium',
          detail: `${m[1]} is assigned a value that is not a fixed string, with no sanitizer visible here.`,
        }),
      );
    }

    for (const m of matchAll(/\.(insertAdjacentHTML)\s*\(|\bdocument\.(write|writeln)\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const args = callArgs(file, open) ?? '';
      if (SANITIZED.test(args)) continue;
      const htmlArg = m[1] ? args.slice(args.indexOf(',') + 1) : args;
      if (/^\s*(["'])[^"']*\1\s*$/.test(htmlArg)) continue;
      const lit = literalAtOrAfter(file, open + 1 + (m[1] ? args.indexOf(',') + 1 : 0));
      if (lit && !lit.interpolated && !isConcatenated(file, lit.start, lit.end)) continue;
      hits.push(
        hit(file, m.index, {
          kind: 'dom-html-sink',
          severity: USER_INPUT.test(args) ? 'high' : 'medium',
          confidence: 'medium',
          detail: `${m[1] ?? 'document.' + m[2]}() inserts non-constant HTML with no sanitizer visible here.`,
        }),
      );
    }

    // res.send(`<h1>${req.query.name}</h1>`)
    for (const m of matchAll(/\b(?:res|reply|response|ctx)\s*\.\s*(?:status\s*\([^)]*\)\s*\.\s*)?(send|write|end|body\s*=)\s*\(?/g, code)) {
      const start = m.index + m[0].length;
      const lit = literalAtOrAfter(file, start);
      if (!lit || lit.quote !== '`' || !lit.interpolated) continue;
      if (!/<[a-z][\s\S]*>/i.test(lit.value) || !USER_INPUT.test(lit.value) || SANITIZED.test(lit.value)) continue;
      hits.push(
        hit(file, m.index, {
          kind: 'server-html',
          severity: 'high',
          confidence: 'high',
          detail: 'An HTML response inserts request data (query, params or body) without escaping.',
        }),
      );
    }
    // Vue v-html / Svelte {@html}
    for (const m of matchAll(/\bv-html\s*=\s*["']([^"']+)["']|\{@html\s+([^}]+)\}/g, file.code)) {
      const expr = m[1] ?? m[2];
      if (SANITIZED.test(expr)) continue;
      hits.push({ kind: 'template-unescaped', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: `${m[1] ? 'v-html' : '{@html}'} renders "${expr.trim().slice(0, 60)}" as raw HTML.` });
    }
    // href/src or location from user data
    for (const m of matchAll(/\b(?:href|src)\s*=\s*\{\s*([^}]*(?:searchParams|query|params|location\.(?:search|hash))[^}]*)\}|(?:window\.)?location(?:\.href)?\s*=\s*([^;\n]*(?:searchParams\.get|location\.(?:search|hash)|params\.|query\.)[^;\n]*)/g, file.code)) {
      hits.push({ kind: 'javascript-url', line: lineAt(file, m.index), severity: 'medium', confidence: 'low', detail: 'A URL from the query string or route params is used as a link target or navigation destination.' });
    }
    return dedupe(hits);
  },
};

function runPython(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  for (const m of matchAll(/\b(mark_safe|Markup|SafeString|render_template_string)\s*\(/g, file.code)) {
    const open = m.index + m[0].length - 1;
    const lit = literalAtOrAfter(file, open + 1);
    const args = callArgs(file, open) ?? '';
    if (lit && !lit.interpolated && /^\s*\)/.test(file.code.slice(lit.end, lit.end + 5))) continue; // constant
    if (SANITIZED.test(args) || /\bbleach\.clean|nh3\.clean|escape\(/.test(args)) continue;
    const ui = USER_INPUT.test(args);
    const ssti = m[1] === 'render_template_string';
    hits.push({
      kind: 'python-mark-safe',
      line: lineAt(file, m.index),
      severity: ssti && ui ? 'critical' : ui ? 'high' : 'medium',
      confidence: ui ? 'high' : 'medium',
      title: ssti ? 'Possible XSS / template injection: render_template_string with dynamic template' : undefined,
      detail: `${m[1]}() is given a value that is not a fixed string${ui ? ' and includes request data' : ''}.`,
    });
  }
  // HTML response built from request data: return f"<h1>{request.args...}</h1>"
  for (const s of file.strings) {
    if (!/<\/?[a-z][\w-]*[\s>]/i.test(s.value)) continue;
    const formatted = s.interpolated || /^\s*(?:%|\.\s*format\s*\()/.test(file.code.slice(s.end, s.end + 20));
    if (!formatted) continue;
    const ctx = file.code.slice(Math.max(0, s.start - 300), s.end + 120);
    if (!USER_INPUT.test(s.value) && !USER_INPUT.test(file.code.slice(s.end, s.end + 120))) {
      if (!/\b(?:return|make_response|HttpResponse|HTMLResponse)\b/.test(file.code.slice(Math.max(0, s.start - 40), s.start)) || !USER_INPUT.test(ctx)) continue;
    }
    if (/\bescape\s*\(|bleach|nh3|html\.escape/.test(ctx)) continue;
    hits.push(hit(file, s.start, { kind: 'server-html', severity: 'high', confidence: 'medium', detail: 'An HTML string is built with request data and returned without escaping.' }));
  }
  return dedupe(hits);
}

function runTemplate(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  const re = /\{\{\s*([^}]*?)\|\s*safe\b[^}]*\}\}|\{%-?\s*autoescape\s+(?:off|false)\b|<%-\s*([^%]*?)%>|\{\{\{\s*([^}]*?)\}\}\}|\bv-html\s*=\s*["']([^"']+)["']|\{!!\s*([^!]*?)!!\}/g;
  for (const m of matchAll(re, file.content)) {
    const expr = (m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? '').trim();
    if (/^(?:body|content|yield|include|partial|csrf_token|form\.hidden_tag\(\))/.test(expr) && !/user|comment|bio|message|query|search|input|description/i.test(expr)) continue;
    if (/sanitiz|bleach|purify|json_script|tojson/i.test(expr)) continue;
    hits.push({ kind: 'template-unescaped', line: lineAt(file, m.index), severity: 'medium', confidence: 'medium', detail: expr ? `"${expr.slice(0, 60)}" is rendered without HTML escaping.` : 'Auto-escaping is turned off for a template block.' });
  }
  return dedupe(hits);
}
