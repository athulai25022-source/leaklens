import { maskSecretsInText } from './secrets';
import type { Finding } from './types';

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** Build a copy-ready prompt for an AI coding agent. Contains only masked code. */
export function buildFixPrompt(f: Finding): string {
  const snippet = f.snippet.map((l) => `${String(l.number).padStart(4)}${l.highlight ? ' >' : '  '} ${l.text}`).join('\n');
  const lines: string[] = [];
  lines.push(`# Security fix request: ${f.title}`);
  lines.push('');
  lines.push(
    'A static scanner (LeakLens) reported a POSSIBLE security issue in my project. Static analysis can be wrong, so please confirm it before changing anything.',
  );
  lines.push('');
  lines.push('## Location');
  lines.push(`- File: ${f.file}`);
  lines.push(`- Line: ${f.line}`);
  lines.push(`- Rule: ${f.ruleId} (${f.ruleName})`);
  lines.push(`- Severity: ${cap(f.severity)} · Confidence: ${cap(f.confidence)}`);
  lines.push('');
  lines.push('## Problem');
  lines.push(f.detail);
  lines.push(f.why);
  lines.push('');
  if (f.snippet.length) {
    lines.push(`## Code at this location${f.isSecret ? ' (secret values are masked; do not try to recover them)' : ' (any secret-like values are masked)'}`);
    lines.push('```');
    lines.push(snippet);
    lines.push('```');
  } else {
    lines.push('## File');
    lines.push(`This finding is based on the file name only (LeakLens does not open binary files). Inspect ${f.file} yourself, but do not print its contents.`);
  }
  lines.push('');
  if (f.related.length) {
    lines.push('## Related locations (same issue or connected code in other places; check and fix these too)');
    for (const r of f.related) lines.push(`- ${r.file}:${r.line}: ${r.note}${r.text ? `\n    \`${r.text}\`` : ''}`);
    lines.push('');
  }
  lines.push('## Step 1: Confirm the issue is real');
  lines.push(`Open ${f.file}${f.snippet.length ? ` around line ${f.line}` : ''} and check whether this is actually a problem. ${f.verifyHint}`);
  lines.push('If it is NOT a real issue, stop, make no changes, and explain why.');
  lines.push('');
  lines.push('## Step 2: Expected secure behaviour');
  lines.push(f.secureBehaviour);
  lines.push('');
  lines.push('## Step 3: Make the fix');
  for (const s of f.fix) lines.push(`- ${s}`);
  lines.push('- Change only what is needed to fix this issue. Do not refactor unrelated code.');
  lines.push('- Do not break existing features, change public APIs or response formats, or remove existing tests.');
  if (f.isSecret) {
    lines.push('- IMPORTANT: This secret must be treated as exposed. Remind me to revoke/rotate it in the provider\'s dashboard and replace it with a new one. Removing it from the code alone is not enough.');
    lines.push('- Never print, log, or write the secret value anywhere, including in your reply.');
  }
  lines.push('');
  lines.push('## Step 4: Prove it with a test');
  lines.push(f.test);
  lines.push('Then run the existing test suite and confirm nothing else broke.');
  lines.push('');
  lines.push('## Report back');
  lines.push('1. Whether the issue was real, and why.');
  lines.push('2. Exactly what you changed (files and lines).');
  lines.push('3. The test you added and its result.');
  if (f.isSecret) lines.push('4. The manual steps I still need to do (revoke and replace the key).');
  // Final safety net: never let an unmasked secret into a prompt.
  return maskSecretsInText(lines.join('\n'));
}
