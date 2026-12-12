import type { AnalyzedFile } from './types';

export type Ecosystem = 'npm' | 'pypi' | 'go' | 'rubygems' | 'composer' | 'cargo' | 'pub';

/** One declared or locked dependency. Versions are parsed from text; nothing is installed or fetched. */
export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  /** declared range as written (manifest), or exact version (lock) */
  spec: string;
  /** exact version if known (lock files, or `==x.y.z` / exact npm pins) */
  version?: string;
  /** lowest version the declared range allows, used when no lock file is present */
  minVersion?: string;
  file: string;
  line: number;
  source: 'manifest' | 'lock';
  dev?: boolean;
  /** git/url/file dependency instead of a registry version */
  remote?: string;
}

const lineOf = (text: string, index: number) => {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
};

/** Find the line of `"name"` / `name==` inside a file, starting the search at `from`. */
function findLine(content: string, needle: RegExp, from = 0): number {
  needle.lastIndex = from;
  const m = needle.exec(content.slice(from));
  return m ? lineOf(content, from + m.index) : 1;
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Lowest concrete version a range allows: ^1.2.3 → 1.2.3, >=2.0 <3 → 2.0, 1.x → 1.0.0, ~=1.4 → 1.4 */
export function minVersionOf(spec: string): string | undefined {
  const s = spec.trim();
  if (!s || /^(?:\*|latest|x|next|beta|canary)$/i.test(s)) return undefined;
  const m = /(?:^|[\s,|^~>=v])(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?/.exec(s.replace(/^[~^=v\s]+/, ' '));
  if (!m) return undefined;
  if (/^\s*<|^\s*!=/.test(s)) return undefined; // upper bound only
  const part = (x?: string) => (x === undefined || x === 'x' || x === '*' ? '0' : x);
  return `${m[1]}.${part(m[2])}.${part(m[3])}`;
}

/** Compare two dotted versions (numeric parts only; pre-release suffixes ignored). */
export function cmpVersion(a: string, b: string): number {
  const pa = a.replace(/^v/i, '').split(/[.+-]/).map((x) => parseInt(x, 10));
  const pb = b.replace(/^v/i, '').split(/[.+-]/).map((x) => parseInt(x, 10));
  for (let i = 0; i < 4; i++) {
    const x = Number.isFinite(pa[i]) ? pa[i] : 0;
    const y = Number.isFinite(pb[i]) ? pb[i] : 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export const normalizePyName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, '-');

const exactNpm = (spec: string) => (/^v?\d+\.\d+\.\d+(?:[-+][\w.]+)?$/.test(spec.trim()) ? spec.trim().replace(/^v/, '') : undefined);

function parsePackageJson(file: AnalyzedFile): Dependency[] {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(file.content);
  } catch {
    return [];
  }
  const out: Dependency[] = [];
  for (const [section, dev] of [['dependencies', false], ['devDependencies', true], ['optionalDependencies', false], ['peerDependencies', false]] as const) {
    const deps = json[section];
    if (!deps || typeof deps !== 'object') continue;
    const secAt = file.content.indexOf(`"${section}"`);
    for (const [name, raw] of Object.entries(deps as Record<string, unknown>)) {
      if (typeof raw !== 'string') continue;
      const spec = raw;
      const remote = /^(?:git\+|git:|github:|https?:|file:|link:|[\w-]+\/[\w.-]+(?:#|$))/.test(spec) ? spec : undefined;
      const alias = /^npm:(@?[^@]+)@(.+)$/.exec(spec);
      out.push({
        ecosystem: 'npm',
        name: alias ? alias[1] : name,
        spec: alias ? alias[2] : spec,
        version: remote ? undefined : exactNpm(alias ? alias[2] : spec),
        minVersion: remote ? undefined : minVersionOf(alias ? alias[2] : spec),
        file: file.path,
        line: findLine(file.content, new RegExp(`"${esc(name)}"\\s*:`), Math.max(0, secAt)),
        source: 'manifest',
        dev,
        remote,
      });
    }
  }
  return out;
}

function parsePackageLock(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  // v2/v3: "node_modules/name": { "version": "x" }  — read line by line to keep line numbers cheap
  const re = /"(?:[^"]*\/)?node_modules\/((?:@[^/"]+\/)?[^/"]+)"\s*:\s*\{/g;
  let m: RegExpExecArray | null;
  const seen = new Set<string>();
  while ((m = re.exec(file.content))) {
    const block = file.content.slice(m.index, m.index + 600).split('}')[0];
    const v = /"version"\s*:\s*"([^"]+)"/.exec(block);
    if (!v) continue;
    const key = `${m[1]}@${v[1]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ecosystem: 'npm', name: m[1], spec: v[1], version: v[1], file: file.path, line: lineOf(file.content, m.index), source: 'lock', dev: /"dev"\s*:\s*true/.test(block) });
  }
  if (out.length === 0) {
    // v1: "dependencies": { "name": { "version": "x" } }
    const re1 = /^\s*"((?:@[^/"]+\/)?[^/"]+)"\s*:\s*\{\s*\n\s*"version"\s*:\s*"([^"]+)"/gm;
    while ((m = re1.exec(file.content))) out.push({ ecosystem: 'npm', name: m[1], spec: m[2], version: m[2], file: file.path, line: lineOf(file.content, m.index), source: 'lock' });
  }
  return out;
}

function parseYarnLock(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  const re = /^"?((?:@[^@/\s"]+\/)?[^@\s",]+)@[^\n]*:\s*\n\s+version:?\s+"?([^"\s]+)"?/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(file.content))) out.push({ ecosystem: 'npm', name: m[1], spec: m[2], version: m[2], file: file.path, line: lineOf(file.content, m.index), source: 'lock' });
  return out;
}

function parsePnpmLock(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  const re = /^\s{2}'?\/?((?:@[^@/\s']+\/)?[^@/\s']+)[@/](\d+\.\d+\.\d+[^\s:'()]*)(?:\([^)]*\))*'?:\s*$/gm;
  let m: RegExpExecArray | null;
  const seen = new Set<string>();
  while ((m = re.exec(file.content))) {
    const key = `${m[1]}@${m[2]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ecosystem: 'npm', name: m[1], spec: m[2], version: m[2], file: file.path, line: lineOf(file.content, m.index), source: 'lock' });
  }
  return out;
}

const PY_REQ = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*((?:[=<>!~]=?|===)\s*[^\s;#]+(?:\s*,\s*(?:[=<>!~]=?)\s*[^\s;#,]+)*)?/;

function pyDep(name: string, spec: string, file: AnalyzedFile, line: number, source: Dependency['source'], dev = false): Dependency {
  const exact = /^\s*===?\s*([\w.+-]+)\s*$/.exec(spec)?.[1];
  return { ecosystem: 'pypi', name: normalizePyName(name), spec: spec.trim() || '*', version: exact, minVersion: exact ?? minVersionOf(spec.replace(/~=/, '>=')), file: file.path, line, source, dev };
}

function parseRequirements(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  file.content.split(/\r?\n/).forEach((raw, i) => {
    const l = raw.replace(/\s+#.*$/, '');
    if (!l.trim() || /^\s*(?:#|-[rceif]|--)/.test(l)) return;
    const url = /^\s*(?:(\S+)\s*@\s*)?((?:git\+|https?:|file:)\S+)/.exec(l);
    if (url) {
      const name = url[1] ?? /#egg=([\w.-]+)/.exec(url[2])?.[1] ?? url[2].split('/').pop()!.replace(/\.git$|[-.]\d.*$/, '');
      out.push({ ...pyDep(name, '', file, i + 1, 'manifest'), remote: url[2] });
      return;
    }
    const m = PY_REQ.exec(l);
    if (m) out.push(pyDep(m[1], m[3] ?? '', file, i + 1, 'manifest', /dev|test/i.test(file.path)));
  });
  return out;
}

function parsePyproject(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  const lines = file.content.split(/\r?\n/);
  let section = '';
  let inArray = false;
  lines.forEach((raw, i) => {
    const l = raw.trim();
    const sec = /^\[([^\]]+)\]/.exec(l);
    if (sec) {
      section = sec[1];
      inArray = false;
      return;
    }
    // PEP 621: dependencies = ["fastapi>=0.100", ...]
    if (/^(?:dependencies|requires)\s*=\s*\[/.test(l) || (/^[\w-]+\s*=\s*\[/.test(l) && /optional-dependencies|dependency-groups/.test(section))) inArray = true;
    if (inArray) {
      for (const q of l.matchAll(/["']([^"']+)["']/g)) {
        const m = PY_REQ.exec(q[1]);
        if (m && !/^(?:setuptools|wheel|hatchling|poetry-core|flit-core)$/i.test(m[1])) out.push(pyDep(m[1], m[3] ?? '', file, i + 1, 'manifest', /optional|group/.test(section)));
      }
      if (l.includes(']')) inArray = false;
      return;
    }
    // Poetry: [tool.poetry.dependencies] name = "^1.2"
    if (/^tool\.poetry\.(?:group\.\w+\.)?(?:dev-)?dependencies$/.test(section)) {
      const m = /^([A-Za-z0-9][\w.-]*)\s*=\s*(?:"([^"]*)"|\{[^}]*version\s*=\s*"([^"]*)")/.exec(l);
      if (m && m[1].toLowerCase() !== 'python') {
        const spec = (m[2] ?? m[3] ?? '').replace(/^\^/, '>=').replace(/^~(?!=)/, '>=');
        out.push(pyDep(m[1], /^\d/.test(spec) ? `==${spec}` : spec, file, i + 1, 'manifest', /dev|group/.test(section)));
      }
    }
  });
  return out;
}

function parsePipfile(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  let section = '';
  file.content.split(/\r?\n/).forEach((raw, i) => {
    const l = raw.trim();
    const sec = /^\[([^\]]+)\]/.exec(l);
    if (sec) return void (section = sec[1]);
    if (section !== 'packages' && section !== 'dev-packages') return;
    const m = /^"?([A-Za-z0-9][\w.-]*)"?\s*=\s*(?:"([^"]*)"|\{[^}]*version\s*=\s*"([^"]*)")/.exec(l);
    if (m) out.push(pyDep(m[1], m[2] ?? m[3] ?? '*', file, i + 1, 'manifest', section === 'dev-packages'));
  });
  return out;
}

function parsePyLock(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  if (/Pipfile\.lock$/.test(file.path)) {
    const re = /^\s*"([A-Za-z0-9][\w.-]*)"\s*:\s*\{[^}]*?"version"\s*:\s*"==([^"]+)"/gm;
    let m: RegExpExecArray | null;
    while ((m = re.exec(file.content))) out.push(pyDep(m[1], `==${m[2]}`, file, lineOf(file.content, m.index), 'lock'));
    return out;
  }
  // poetry.lock / uv.lock: [[package]] name = "x" version = "y"
  const re = /\[\[package\]\]\s*\n\s*name\s*=\s*"([^"]+)"\s*\n\s*version\s*=\s*"([^"]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(file.content))) out.push(pyDep(m[1], `==${m[2]}`, file, lineOf(file.content, m.index), 'lock'));
  return out;
}

function parseOther(file: AnalyzedFile): Dependency[] {
  const out: Dependency[] = [];
  const name = file.path.split('/').pop()!;
  const lines = file.content.split(/\r?\n/);
  if (name === 'go.mod') {
    lines.forEach((l, i) => {
      const m = /^\s*(?:require\s+)?([\w.-]+\.[\w.-]+\/[\w./-]+)\s+v([\w.+-]+)/.exec(l);
      if (m) out.push({ ecosystem: 'go', name: m[1], spec: m[2], version: m[2].replace(/[-+].*$/, ''), file: file.path, line: i + 1, source: 'manifest' });
    });
  } else if (name === 'Gemfile') {
    lines.forEach((l, i) => {
      const m = /^\s*gem\s+['"]([\w.-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/.exec(l);
      if (m) out.push({ ecosystem: 'rubygems', name: m[1], spec: m[2] ?? '*', minVersion: m[2] ? minVersionOf(m[2]) : undefined, file: file.path, line: i + 1, source: 'manifest', remote: /git:|github:|path:/.test(l) ? l.trim() : undefined });
    });
  } else if (name === 'composer.json' || name === 'Cargo.toml' || name === 'pubspec.yaml') {
    const eco: Ecosystem = name === 'composer.json' ? 'composer' : name === 'Cargo.toml' ? 'cargo' : 'pub';
    let inDeps = false;
    lines.forEach((l, i) => {
      if (/^\s*"?(?:require|require-dev|\[?dependencies\]?|\[dev-dependencies\]|dev_dependencies|dependencies)"?\s*[:=]?\s*\{?\s*$/.test(l) || /^\[(?:dev-)?dependencies\]/.test(l.trim())) return void (inDeps = true);
      if (/^\s*[}\]]|^\[/.test(l) && !/^\[(?:dev-)?dependencies/.test(l.trim())) inDeps = false;
      if (!inDeps) return;
      const m = /^\s*"?([\w./-]+)"?\s*[:=]\s*"?([^",{}\n]*)"?/.exec(l);
      if (m && !/^(?:php|flutter|sdk)$/.test(m[1])) out.push({ ecosystem: eco, name: m[1], spec: m[2].trim() || '*', minVersion: minVersionOf(m[2]), file: file.path, line: i + 1, source: 'manifest' });
    });
  }
  return out;
}

const cache = new WeakMap<AnalyzedFile, Dependency[]>();

/** Dependencies declared or locked in one file (empty for non-dependency files). */
export function dependenciesOf(file: AnalyzedFile): Dependency[] {
  if (file.kind !== 'deps') return [];
  let deps = cache.get(file);
  if (deps) return deps;
  const name = file.path.split('/').pop()!.toLowerCase();
  try {
    if (name === 'package.json') deps = parsePackageJson(file);
    else if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') deps = parsePackageLock(file);
    else if (name === 'yarn.lock') deps = parseYarnLock(file);
    else if (name === 'pnpm-lock.yaml') deps = parsePnpmLock(file);
    else if (/^requirements|^constraints/.test(name)) deps = parseRequirements(file);
    else if (name === 'pyproject.toml') deps = parsePyproject(file);
    else if (name === 'pipfile') deps = parsePipfile(file);
    else if (name === 'pipfile.lock' || name === 'poetry.lock' || name === 'uv.lock') deps = parsePyLock(file);
    else deps = parseOther(file);
  } catch {
    deps = [];
  }
  cache.set(file, deps);
  return deps;
}

/** Every dependency in the project. */
export function allDependencies(files: AnalyzedFile[]): Dependency[] {
  return files.flatMap(dependenciesOf);
}
