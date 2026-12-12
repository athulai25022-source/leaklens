import { callArgs, lineAt, literalAtOrAfter } from '../lex';
import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { dedupe, firstArgIsConstant, hit, isConcatenated, matchAll, USER_INPUT } from './util';

const CHILD_PROCESS = /(?:require\s*\(\s*|from\s+|import\s*\(\s*)["'](?:node:)?child_process["']|["']shelljs["']|["']execa["']/;

const COMMON_REFS = [
  { id: 'CWE-78', label: 'OS Command Injection' },
  { id: 'OWASP A03:2021', label: 'Injection' },
];

export const commandInjectionRule: Rule = {
  id: 'LL-EXEC-004',
  name: 'Command injection and dynamic code execution',
  summary: 'Shell commands built from variables (child_process, os.system, subprocess shell=True), eval/exec, new Function(), string timers and unsafe deserialization (pickle, yaml.load).',
  appliesTo: ['js', 'py'],
  kinds: {
    'shell-dynamic': {
      title: 'Possible command injection: shell command built from a variable',
      why:
        'This code runs a shell command whose text is built from a variable. If any part of that text can come from a user, they may be able to add their own commands, which then run on your server with your app\'s permissions.',
      attackScenario: [
        'A user supplies input (for example a file name or URL) that is passed into this command.',
        'The shell interprets special characters in that input as extra commands.',
        'Those commands run on the server, potentially reading secrets, changing files or taking over the machine.',
      ],
      fix: [
        'Avoid the shell: use execFile/spawn with the program and an array of arguments (no shell: true).',
        'Validate input against a strict allow-list (e.g. known file names, numeric IDs) before using it.',
        'Prefer a library API over shelling out where one exists.',
      ],
      secureBehaviour:
        'User input is never interpreted by a shell. Commands are run as a fixed program with separate arguments, and invalid input is rejected before execution.',
      test:
        'Add a test that passes input containing shell metacharacters (such as ; | & $ and backticks) through this code path and asserts it is either rejected or passed as a single literal argument, with no extra command executed (e.g. mock child_process and assert the exact program and argument array).',
      verifyHint: 'Trace where the command text comes from. If it is fully constant or built only from server-controlled values, the risk is low.',
      references: COMMON_REFS,
    },
    'spawn-shell': {
      title: 'Possible command injection: process spawned with shell: true',
      why:
        'Spawning a process with shell: true makes the arguments go through a shell. If any argument can come from a user, special characters in it can run additional commands.',
      attackScenario: [
        'A user supplies input that becomes one of the arguments.',
        'Because a shell is used, characters in that input are interpreted as shell syntax.',
        'Extra commands run on the server with the app\'s permissions.',
      ],
      fix: [
        'Remove shell: true and pass arguments as an array.',
        'Validate input against an allow-list before using it.',
      ],
      secureBehaviour: 'Processes are spawned without a shell, with arguments passed as an array, so input is never interpreted as shell syntax.',
      test: 'Add a test that passes input containing shell metacharacters and asserts no shell is used (mock spawn and assert the options do not include shell: true) and the input is passed as one argument.',
      verifyHint: 'Check whether any argument can contain user-controlled text.',
      references: COMMON_REFS,
    },
    'eval': {
      title: 'Dynamic code execution with eval()',
      why:
        'eval() runs a string as JavaScript code. If any part of that string can be influenced by a user, they can run their own code inside your app (on the server, or in other users\' browsers).',
      attackScenario: [
        'A user supplies text that reaches this eval call.',
        'The text is executed as code with the full permissions of the app.',
        'The attacker can read data, call internal functions or take over the process or page.',
      ],
      fix: [
        'Remove eval. Use JSON.parse for data, a lookup table/map for choosing behaviour, or a safe expression parser if formulas are needed.',
      ],
      secureBehaviour: 'No user-influenced string is ever executed as code. Data is parsed as data (e.g. JSON.parse) and behaviour is chosen from a fixed set.',
      test: 'Add a test that feeds input containing JavaScript code through this path and asserts it is treated as data (rejected or returned as a string) and never executed.',
      verifyHint: 'Check where the evaluated string comes from. Fully constant strings are low risk but still worth replacing.',
      references: [
        { id: 'CWE-95', label: 'Eval Injection' },
        { id: 'OWASP A03:2021', label: 'Injection' },
      ],
    },
    'new-function': {
      title: 'Dynamic code execution with new Function()',
      why:
        'new Function() compiles a string into executable code, the same risk as eval(). If the string can be influenced by a user, they can run their own code.',
      attackScenario: [
        'A user supplies text that is used to build this function.',
        'The text is compiled and executed as code.',
        'The attacker can read data or run arbitrary logic inside the app.',
      ],
      fix: ['Replace new Function with ordinary functions, a lookup table, or a safe parser for the specific format you need.'],
      secureBehaviour: 'No code is compiled from strings at runtime.',
      test: 'Add a test that passes code-like input through this path and asserts it is not executed.',
      verifyHint: 'Check where the function body string comes from.',
      references: [{ id: 'CWE-95', label: 'Eval Injection' }],
    },
    'string-timer': {
      title: 'setTimeout/setInterval called with a code string',
      why: 'Passing a string to setTimeout or setInterval makes it run as code, like eval(). If the string includes user input, that input can run as code.',
      attackScenario: [
        'A user supplies text that is included in the timer string.',
        'When the timer fires, the string runs as JavaScript.',
        'The attacker\'s code runs with the page or server permissions.',
      ],
      fix: ['Pass a function instead of a string: setTimeout(() => doThing(value), ms).'],
      secureBehaviour: 'Timers are always given functions, never strings.',
      test: 'Add a test asserting the timer callback is a function and input containing code is not executed.',
      verifyHint: 'Check whether the string includes any variable data.',
      references: [{ id: 'CWE-95', label: 'Eval Injection' }],
    },

    'unsafe-deserialize': {
      title: 'Unsafe deserialization of untrusted data',
      why:
        'Some deserializers (Python pickle/marshal/shelve, yaml.load without a safe loader, node-serialize) can run code while loading data. If the data can come from a user, a cookie, an upload or a cache someone else can write to, loading it can execute an attacker\'s code on your server.',
      attackScenario: [
        'An attacker crafts a serialized payload and gets it into the data this code loads (request body, cookie, uploaded file, shared cache).',
        'The deserializer reconstructs objects and, as part of that, runs code embedded in the payload.',
        'The attacker\'s code runs on the server with the app\'s permissions.',
      ],
      fix: [
        'Use a data-only format such as JSON for anything that crosses a trust boundary.',
        'For YAML use yaml.safe_load (or yaml.load(..., Loader=yaml.SafeLoader)).',
        'Only unpickle data you created and protected yourself (e.g. signed with HMAC), never user-supplied data.',
      ],
      secureBehaviour: 'Untrusted input is only parsed with data-only parsers (JSON, yaml.safe_load); nothing a user sends can create arbitrary objects or run code.',
      test: 'Add a test that loads a document containing a language-specific object tag/payload marker and asserts it is rejected or loaded as plain data.',
      verifyHint: 'Check where the loaded bytes come from. Data written only by your own trusted process is lower risk.',
      references: [
        { id: 'CWE-502', label: 'Deserialization of Untrusted Data' },
        { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' },
      ],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    if (file.kind === 'py') return runPython(file);
    const hits: RuleHit[] = [];
    const code = file.code;

    if (CHILD_PROCESS.test(code)) {
      for (const m of matchAll(/(?:(?<![\w$.])|\b(?:child_process|childProcess|cp|shell|proc)\s*\.\s*)(exec|execSync)\s*\(/g, code)) {
        const open = m.index + m[0].length - 1;
        if (firstArgIsConstant(file, open)) continue;
        const args = callArgs(file, open) ?? '';
        const firstArg = args.split(',')[0];
        const userInput = USER_INPUT.test(firstArg) || USER_INPUT.test(args);
        hits.push(
          hit(file, m.index, {
            kind: 'shell-dynamic',
            severity: 'critical',
            confidence: userInput ? 'high' : 'medium',
            detail: `${m[1]}() runs a shell command whose text is not a fixed string${userInput ? ' and includes request data' : ''}.`,
          }),
        );
      }
      for (const m of matchAll(/(?<![\w$])(spawn|spawnSync|execFile|execFileSync)\s*\(/g, code)) {
        const open = m.index + m[0].length - 1;
        const args = callArgs(file, open) ?? '';
        if (!/\bshell\s*:\s*true\b/.test(args)) continue;
        const lit = literalAtOrAfter(file, open + 1);
        const constantArgs = !!lit && !lit.interpolated && /^\s*,\s*\[\s*(?:(["'])[^"']*\1\s*,?\s*)*\]/.test(code.slice(lit.end, lit.end + 300));
        if (constantArgs) continue;
        hits.push(
          hit(file, m.index, {
            kind: 'spawn-shell',
            severity: 'high',
            confidence: USER_INPUT.test(args) ? 'high' : 'medium',
            detail: `${m[1]}() is called with shell: true and non-constant arguments.`,
          }),
        );
      }
    }

    for (const m of matchAll(/(?<![\w$.])eval\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const constant = firstArgIsConstant(file, open);
      if (constant) continue;
      const args = callArgs(file, open) ?? '';
      hits.push(
        hit(file, m.index, {
          kind: 'eval',
          severity: USER_INPUT.test(args) ? 'critical' : 'high',
          confidence: USER_INPUT.test(args) ? 'high' : 'medium',
          detail: 'eval() is called with a value that is not a fixed string.',
        }),
      );
    }

    for (const m of matchAll(/\bnew\s+Function\s*\(|(?<![\w$.])Function\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const args = callArgs(file, open) ?? '';
      // all-constant arguments are low risk
      const allLiterals = args.trim() === '' || args.split(',').every((a) => /^\s*(["'])[^"']*\1\s*$/.test(a));
      if (allLiterals) continue;
      hits.push(
        hit(file, m.index, {
          kind: 'new-function',
          severity: 'high',
          confidence: USER_INPUT.test(args) ? 'high' : 'medium',
          detail: 'Function() is constructed from a string that is not fully constant.',
        }),
      );
    }

    for (const m of matchAll(/require\s*\(\s*["'](?:node-serialize|serialize-to-js)["']\s*\)|\.unserialize\s*\(/g, code)) {
      hits.push({ kind: 'unsafe-deserialize', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', detail: 'A serializer that can execute code while loading data is used.' });
    }
    for (const m of matchAll(/\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|new\s+vm\s*\.\s*Script\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      if (firstArgIsConstant(file, open)) continue;
      hits.push({ kind: 'eval', line: lineAt(file, m.index), severity: 'high', confidence: 'medium', title: 'Dynamic code execution with the vm module', detail: 'Node vm runs a non-constant code string; vm is not a security sandbox.' });
    }

    for (const m of matchAll(/(?<![\w$.])(?:window\.)?(setTimeout|setInterval)\s*\(/g, code)) {
      const open = m.index + m[0].length - 1;
      const lit = literalAtOrAfter(file, open + 1);
      if (!lit) continue;
      if (!lit.interpolated && !isConcatenated(file, lit.start, lit.end)) continue;
      hits.push(
        hit(file, m.index, {
          kind: 'string-timer',
          severity: 'medium',
          confidence: 'high',
          detail: `${m[1]}() is given a code string built from variables.`,
        }),
      );
    }
    return dedupe(hits);
  },
};

/** Python: os.system/popen, subprocess with shell=True, eval/exec, pickle, yaml.load. */
function runPython(file: AnalyzedFile): RuleHit[] {
  const hits: RuleHit[] = [];
  const code = file.code;

  for (const m of matchAll(/\bos\s*\.\s*(system|popen)\s*\(|\bcommands\s*\.\s*getoutput\s*\(/g, code)) {
    const open = m.index + m[0].length - 1;
    if (firstArgIsConstant(file, open)) continue;
    const args = callArgs(file, open) ?? '';
    const ui = USER_INPUT.test(args);
    hits.push(hit(file, m.index, { kind: 'shell-dynamic', severity: 'critical', confidence: ui ? 'high' : 'medium', detail: `os.${m[1] ?? 'getoutput'}() runs a shell command built from a variable${ui ? ' including request data' : ''}.` }));
  }
  for (const m of matchAll(/\bsubprocess\s*\.\s*(run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(/g, code)) {
    const open = m.index + m[0].length - 1;
    const args = callArgs(file, open) ?? '';
    const shell = /\bshell\s*=\s*True\b/.test(args) || /getoutput|getstatusoutput/.test(m[1]);
    if (!shell || firstArgIsConstant(file, open)) continue;
    const ui = USER_INPUT.test(args);
    hits.push(hit(file, m.index, { kind: 'spawn-shell', severity: ui ? 'critical' : 'high', confidence: ui ? 'high' : 'medium', title: 'Possible command injection: subprocess with shell=True', detail: `subprocess.${m[1]}() runs through a shell with a command that is not a fixed string.` }));
  }
  for (const m of matchAll(/(?<![\w.])(eval|exec)\s*\(/g, code)) {
    const open = m.index + m[0].length - 1;
    if (firstArgIsConstant(file, open)) continue;
    const args = callArgs(file, open) ?? '';
    const ui = USER_INPUT.test(args);
    hits.push(hit(file, m.index, { kind: 'eval', severity: ui ? 'critical' : 'high', confidence: ui ? 'high' : 'medium', title: `Dynamic code execution with ${m[1]}()`, detail: `${m[1]}() runs a value that is not a fixed string as Python code. (ast.literal_eval is the safe alternative for data.)` }));
  }
  for (const m of matchAll(/\b(?:pickle|cPickle|dill|marshal|shelve|joblib)\s*\.\s*(?:loads?|open)\s*\(|\bpd\s*\.\s*read_pickle\s*\(/g, code)) {
    const args = callArgs(file, m.index + m[0].length - 1) ?? '';
    const ui = USER_INPUT.test(args) || /request|upload|cookie/i.test(args);
    hits.push({ kind: 'unsafe-deserialize', line: lineAt(file, m.index), severity: ui ? 'critical' : 'medium', confidence: ui ? 'high' : 'low', detail: `${m[0].replace(/\s|\($/g, '')} can execute code while loading${ui ? ', and the data appears to come from the request' : '; check the data source is trusted'}.` });
  }
  for (const m of matchAll(/\byaml\s*\.\s*(load|load_all|unsafe_load|full_load)\s*\(/g, code)) {
    const args = callArgs(file, m.index + m[0].length - 1) ?? '';
    if (/^load/.test(m[1]) && /Loader\s*=\s*(?:yaml\.)?(?:C?SafeLoader|BaseLoader)/.test(args)) continue;
    hits.push({ kind: 'unsafe-deserialize', line: lineAt(file, m.index), severity: 'high', confidence: 'high', title: 'yaml.load without a safe loader', detail: `yaml.${m[1]}() can construct arbitrary Python objects; use yaml.safe_load.` });
  }
  return dedupe(hits);
}
