import { ADVISORIES, ADVISORY_DATA_AS_OF, COMPROMISED_VERSIONS, DEPRECATED, KNOWN_LEGIT_NEAR, MALICIOUS_PACKAGES, NODE_BUILTINS, POPULAR, PY_IMPORT_NAME, type Advisory } from '../advisories';
import { allDependencies, cmpVersion, dependenciesOf, type Dependency } from '../deps';
import { lineAt } from '../lex';
import type { AnalyzedFile, FindingContent, ProjectHit, Rule, RuleHit, ScanContext, Severity } from '../types';
import { dedupe, matchAll, perScan } from './util';

const SUPPLY_REFS = [
  { id: 'OWASP A06:2021', label: 'Vulnerable and Outdated Components' },
  { id: 'CWE-1104', label: 'Use of Unmaintained Third Party Components' },
];

const AUDIT = 'Also run the ecosystem audit tool (npm audit / pnpm audit / yarn npm audit, or pip-audit) to catch advisories LeakLens does not bundle.';

const content = (o: Pick<FindingContent, 'title' | 'why' | 'attackScenario' | 'fix' | 'secureBehaviour' | 'test' | 'verifyHint'> & Partial<FindingContent>): FindingContent => ({
  references: SUPPLY_REFS,
  ...o,
});

const SEV: Severity[] = ['critical', 'high', 'medium', 'low'];
const lower = (s: Severity): Severity => SEV[Math.min(3, SEV.indexOf(s) + 1)];
const worst = (a: Severity, b: Severity) => (SEV.indexOf(a) <= SEV.indexOf(b) ? a : b);

function affected(a: Advisory, version: string): boolean {
  return a.ranges.some((r) => (!r.introduced || cmpVersion(version, r.introduced) >= 0) && (!r.fixed || cmpVersion(version, r.fixed) < 0));
}

/** Smallest fixed version above `version` across the advisory ranges. */
function fixedFor(list: Advisory[], version: string): string | undefined {
  let best: string | undefined;
  for (const a of list)
    for (const r of a.ranges) {
      if (!r.fixed || cmpVersion(r.fixed, version) <= 0) continue;
      if (r.introduced && cmpVersion(version, r.introduced) < 0) continue;
      if (!best || cmpVersion(r.fixed, best) > 0) best = r.fixed; // need the highest fix among affecting advisories
    }
  return best;
}

/** Damerau-Levenshtein distance capped at 2. */
function nearDistance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 1) return 2;
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  return d[a.length][b.length];
}

const squash = (n: string) => n.toLowerCase().replace(/[-_.]/g, '');

function lookalikeOf(dep: Dependency): string | undefined {
  if (dep.ecosystem !== 'npm' && dep.ecosystem !== 'pypi') return undefined;
  const list = POPULAR[dep.ecosystem];
  const name = dep.name.toLowerCase();
  if (list.includes(name) || KNOWN_LEGIT_NEAR.has(name) || name.length < 5) return undefined;
  for (const p of list) {
    if (p.length < 5) continue;
    if (squash(p) === squash(name)) return p; // separator confusion: python_dateutil vs python-dateutil (pip normalises, npm does not)
    if (nearDistance(name, p) === 1 && !name.startsWith(p + '-') && !p.startsWith(name + '-')) return p;
  }
  // python3-x / py-x / x-python variants of popular packages
  const stripped = name.replace(/^(?:python3?-|py-?)|-python$|(?:\.js|-js)$/, '');
  if (stripped !== name && list.includes(stripped) && !list.includes(name)) return stripped;
  return undefined;
}

/** First import/require of a package in scanned code, for "used here" links. */
function findUsage(ctx: ScanContext, dep: Dependency): { file: string; line: number } | undefined {
  const index = perScan(ctx, 'importIndex', () => {
    const map = new Map<string, { file: string; line: number }>();
    for (const f of ctx.files) {
      if (f.kind === 'js') {
        for (const m of matchAll(/(?:from\s+|require\s*\(\s*|import\s*\(\s*|import\s+)['"]((?:@[\w.-]+\/)?[\w.-]+)(?:\/[^'"]*)?['"]/g, f.code)) {
          const k = `npm:${m[1]}`;
          if (!map.has(k)) map.set(k, { file: f.path, line: lineAt(f, m.index) });
        }
      } else if (f.kind === 'py') {
        for (const m of matchAll(/^\s*(?:from\s+([\w]+)[\w.]*\s+import|import\s+([\w]+))/gm, f.code)) {
          const k = `py:${m[1] ?? m[2]}`;
          if (!map.has(k)) map.set(k, { file: f.path, line: lineAt(f, m.index) });
        }
      }
    }
    return map;
  });
  if (dep.ecosystem === 'npm') return index.get(`npm:${dep.name}`);
  if (dep.ecosystem === 'pypi') return index.get(`py:${PY_IMPORT_NAME[dep.name] ?? dep.name.replace(/-/g, '_')}`);
  return undefined;
}

/**
 * For a version range (no lock file), would a fresh install already pick up the fix?
 * ^1.2.3 → any 1.x; ~1.2.3 / ~=1.2.3 → any 1.2.x; >=1.2.3 with no upper bound → anything.
 */
function fixReachable(spec: string, min: string, fixed: string): boolean {
  const s = spec.trim();
  if (/^>=?/.test(s) && !/</.test(s)) return true;
  const [maj, minr] = min.split('.');
  const [fmaj, fmin] = fixed.split('.');
  if (s.startsWith('^')) return maj === '0' ? fmaj === '0' && fmin === minr : fmaj === maj;
  if (s.startsWith('~')) return fmaj === maj && fmin === minr;
  return false;
}

const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');

export const dependenciesRule: Rule = {
  id: 'LL-DEPS-011',
  name: 'Vulnerable, malicious and suspicious dependencies',
  summary: `Dependencies with known advisories (bundled list, ${ADVISORY_DATA_AS_OF}), compromised releases, known-malicious and look-alike (typosquat / hallucinated) package names, deprecated packages, unpinned or remote dependencies, insecure registries and risky install scripts.`,
  appliesTo: ['deps', 'config'],
  kinds: {
    'vulnerable-version': content({
      title: 'Dependency version with a known security advisory',
      why: 'The project depends on a version of this package with a publicly known vulnerability. Attackers scan for apps using vulnerable versions because the weakness and how to trigger it are already documented.',
      attackScenario: [
        'An attacker identifies the library and version (from error pages, bundles, headers or a public repository).',
        'They use the published details of the advisory against the part of your app that uses this library.',
        'Depending on the advisory, this can lead to data exposure, denial of service or code execution.',
      ],
      fix: [
        'Upgrade to at least the fixed version shown (prefer the latest release in the same major version), then regenerate the lock file.',
        'If it is a transitive dependency, upgrade the parent package or add an override/resolution (npm "overrides", yarn "resolutions", pip constraints).',
        AUDIT,
      ],
      secureBehaviour: 'The lock file resolves this package to a version that is not affected by the advisory, and the audit tool reports no known vulnerabilities for it.',
      test: 'Run the existing test suite after upgrading; add an npm audit / pip-audit step to CI that fails on high or critical advisories.',
      verifyHint: 'Check the resolved version in the lock file (not just the range in the manifest) and whether the vulnerable feature is actually used.',
    }),
    'compromised-release': content({
      title: 'Known compromised package release',
      why: 'This exact version of the package was published by an attacker or sabotaged by its maintainer. Installing it runs malicious code on developer machines, CI and servers.',
      attackScenario: [
        'The package is installed (npm install / CI build).',
        'Its malicious code runs during install or when imported.',
        'It steals credentials, tokens or wallet keys, or damages files.',
      ],
      fix: [
        'Pin a known-good version immediately and regenerate the lock file.',
        'Treat machines and CI that installed it as compromised: rotate every credential they had access to.',
        AUDIT,
      ],
      secureBehaviour: 'No compromised version is present in any manifest or lock file.',
      test: 'Add a CI step (npm audit signatures / a deny-list check) that fails if this version is resolved.',
      verifyHint: 'Confirm the exact resolved version in the lock file.',
      references: [{ id: 'CWE-506', label: 'Embedded Malicious Code' }, { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    }),
    'malicious-package': content({
      title: 'Known malicious package name',
      why: 'This package name is a known malicious typosquat of a popular package. These were published to steal environment variables, credentials or tokens when installed.',
      attackScenario: [
        'Someone (or an AI agent) adds the look-alike name instead of the real package.',
        'Installing it runs the attacker\'s code.',
        'Secrets from the environment (.env, cloud credentials, npm tokens) are sent to the attacker.',
      ],
      fix: ['Remove it and install the real package it imitates.', 'Rotate any secrets on machines where it was installed.', AUDIT],
      secureBehaviour: 'Only the genuine, intended packages are declared.',
      test: 'Add a CI check that fails if this package name appears in any manifest or lock file.',
      verifyHint: 'Compare the name character by character with the package you meant to use.',
      references: [{ id: 'CWE-506', label: 'Embedded Malicious Code' }, { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    }),
    'lookalike-package': content({
      title: 'Package name looks like a typo of a popular package',
      why: 'This name is one character away from (or a variant of) a very popular package. Attackers register such names ("typosquatting"), and AI agents sometimes invent package names that attackers then register ("slopsquatting"). It may be legitimate, but it is worth checking before you install it.',
      attackScenario: [
        'A look-alike name ends up in the manifest by typo or AI hallucination.',
        'An attacker has published a package under that name.',
        'Installing it runs their code with access to your environment and secrets.',
      ],
      fix: [
        'Check the package on its registry page: owner, download count, repository link and publish date.',
        'If you meant the popular package, replace the name and regenerate the lock file.',
      ],
      secureBehaviour: 'Every dependency name is the intended, reputable package.',
      test: 'Add a CI check (e.g. a dependency allow-list or lockfile-lint) for unexpected package names.',
      verifyHint: 'If this is a real, intentionally chosen package with a healthy history, this finding can be dismissed.',
      references: [{ id: 'CWE-1357', label: 'Reliance on Insufficiently Trustworthy Component' }],
    }),
    'deprecated-package': content({
      title: 'Deprecated, placeholder or commonly confused package',
      why: 'This package is deprecated, unmaintained, an empty placeholder, or a different package from the one usually intended. It will not receive security fixes, or it does not do what the code expects.',
      attackScenario: [
        'A vulnerability is found in the unmaintained package (or the wrong package is installed).',
        'No fix will be published.',
        'The app stays exposed, or security code silently relies on the wrong library.',
      ],
      fix: ['Replace it with the maintained alternative named in the details and update the code that imports it.'],
      secureBehaviour: 'Only maintained packages are used, and each import refers to the intended library.',
      test: 'Run the test suite after replacing the package; add a test covering the code path that used it.',
      verifyHint: 'Check the package registry page for a deprecation notice.',
    }),
    'undeclared-import': content({
      title: 'Imported package is not declared in package.json',
      why: 'Code imports a package that is not listed in any package.json. This is a common sign of an AI-hallucinated dependency. If someone later runs "npm install <name>" to fix the error, they may install whatever an attacker registered under that name.',
      attackScenario: [
        'The build fails because the imported package is missing.',
        'A developer or agent installs the package by that name without checking it.',
        'If the name was hallucinated and registered by an attacker, their code runs during install.',
      ],
      fix: [
        'Check that the package really exists and is the intended one (registry page, repository, downloads).',
        'If it is real, add it explicitly with a pinned version; otherwise replace the import with the correct package or local module.',
      ],
      secureBehaviour: 'Every imported third-party package is declared in package.json and locked to a reviewed version.',
      test: 'Add a lint rule (eslint-plugin-import no-extraneous-dependencies / depcheck) to CI.',
      verifyHint: 'Ignore if this is a path alias (tsconfig "paths"), a workspace package, or provided by the runtime (e.g. Deno, Bun, a framework virtual module).',
      references: [{ id: 'CWE-1357', label: 'Reliance on Insufficiently Trustworthy Component' }],
    }),
    'unpinned-dependency': content({
      title: 'Dependency version is not pinned',
      why: 'This dependency uses "*", "latest" or no version at all, and no lock file pins it. Each install can pull a different (possibly compromised or breaking) release.',
      attackScenario: [
        'An attacker compromises the package maintainer\'s account and publishes a malicious release.',
        'Your next deploy installs the newest version automatically.',
        'The malicious code runs in your production environment.',
      ],
      fix: ['Pin versions (exact or a caret/tilde range) and commit a lock file (package-lock.json, pnpm-lock.yaml, poetry.lock, uv.lock or pip-compile output).', 'Install with npm ci / pip install --require-hashes in CI.'],
      secureBehaviour: 'Builds install exactly the reviewed versions recorded in a committed lock file.',
      test: 'Make CI fail if the lock file is missing or out of date (npm ci, poetry check --lock, pip-compile --dry-run).',
      verifyHint: 'Check whether a lock file exists elsewhere in the repository and is used for deployments.',
      references: [{ id: 'CWE-1357', label: 'Reliance on Insufficiently Trustworthy Component' }, { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    }),
    'remote-dependency': content({
      title: 'Dependency installed from a URL or git without integrity pinning',
      why: 'This dependency comes from a URL, plain HTTP or a git branch instead of the registry. Its content can change without notice, and plain HTTP can be tampered with in transit.',
      attackScenario: [
        'The URL, repository or branch is changed by someone else (or intercepted over HTTP).',
        'The next install pulls the modified code.',
        'That code runs in your build or production environment.',
      ],
      fix: ['Prefer a published registry version.', 'If a git dependency is necessary, pin a full commit hash and use https.', 'Never install packages over plain http.'],
      secureBehaviour: 'Every dependency resolves to an immutable, integrity-checked artifact.',
      test: 'Add lockfile-lint (npm) or pip --require-hashes in CI to reject unpinned or insecure sources.',
      verifyHint: 'Check whether the URL points to a commit hash or tagged release you control.',
      references: [{ id: 'CWE-494', label: 'Download of Code Without Integrity Check' }],
    }),
    'insecure-registry': content({
      title: 'Insecure package registry configuration',
      why: 'The package source is configured over plain HTTP, with TLS checks disabled, with a hardcoded registry token, or with an extra index that enables dependency confusion (a public package with the same name as your private one gets installed instead).',
      attackScenario: [
        'An attacker publishes a package with the same name as one of your private packages on the public index, or intercepts HTTP traffic.',
        'The installer picks the attacker\'s package.',
        'Their code runs in CI or production.',
      ],
      fix: [
        'Use https registries only and never disable TLS verification (strict-ssl, --trusted-host).',
        'Use --index-url with a single private proxy that mirrors public packages instead of --extra-index-url; scope private npm packages (@company/...).',
        'Move registry tokens to CI secrets / environment variables (${NPM_TOKEN}).',
      ],
      secureBehaviour: 'Packages come only from trusted https registries; private names cannot be shadowed by public packages; no tokens are committed.',
      test: 'Add a CI check that the registry configuration contains no http:// URLs, no --extra-index-url and no literal tokens.',
      verifyHint: 'Check whether this file is used by CI/deployments and whether the extra index is your own proxy.',
      references: [{ id: 'CWE-427', label: 'Uncontrolled Search Path Element' }, { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    }),
    'install-script': content({
      title: 'Install script downloads or runs remote code',
      why: 'A package.json lifecycle script (preinstall/postinstall/prepare) downloads or evaluates code at install time. Anyone installing the project, including CI, runs it automatically.',
      attackScenario: [
        'The remote script URL or its server is compromised.',
        'Every npm install runs the new content.',
        'Developer machines and CI secrets are exposed.',
      ],
      fix: ['Remove the remote download from install scripts; commit the needed files or use a pinned, checksum-verified tool.', 'Run npm install with --ignore-scripts in CI where possible.'],
      secureBehaviour: 'Installing dependencies never downloads and executes unpinned remote code.',
      test: 'Run npm ci --ignore-scripts in CI and verify the build still works.',
      verifyHint: 'Check what the script downloads and whether its integrity is verified.',
      references: [{ id: 'CWE-494', label: 'Download of Code Without Integrity Check' }],
    }),
    'missing-lockfile': content({
      title: 'No lock file for project dependencies',
      why: 'Dependencies are declared with version ranges but no lock file was found, so every install can resolve different versions, including newly compromised releases.',
      attackScenario: [
        'A dependency (or one of its own dependencies) publishes a malicious or broken release.',
        'Your next build resolves to it because nothing pins the exact version.',
        'The new code runs in production.',
      ],
      fix: ['Generate and commit a lock file (npm install → package-lock.json, pnpm, yarn, poetry lock, uv lock or pip-compile).', 'Use npm ci / frozen-lockfile installs in CI.'],
      secureBehaviour: 'Every build installs the exact dependency tree recorded in the committed lock file.',
      test: 'Make CI fail when the lock file is missing or not in sync with the manifest.',
      verifyHint: 'The lock file may exist but not have been uploaded; check the repository.',
      references: [{ id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    }),
  },

  run(file: AnalyzedFile): RuleHit[] {
    const hits: RuleHit[] = [];
    const name = file.path.split('/').pop()!.toLowerCase();
    const add = (re: RegExp, h: Omit<RuleHit, 'line'>, src = file.code) => {
      for (const m of matchAll(re, src)) hits.push({ ...h, line: lineAt(file, m.index) });
    };

    if (name === 'package.json') {
      try {
        const scripts = (JSON.parse(file.content).scripts ?? {}) as Record<string, string>;
        for (const [k, v] of Object.entries(scripts)) {
          if (!/^(?:pre|post)?install$|^prepare$|^prepublish$/.test(k) || typeof v !== 'string') continue;
          if (!/\b(?:curl|wget|Invoke-WebRequest|iwr|bash\s+-c|sh\s+-c|node\s+-e|eval|base64|powershell)\b|https?:\/\//i.test(v)) continue;
          const at = file.content.indexOf(`"${k}"`);
          hits.push({ kind: 'install-script', line: lineAt(file, Math.max(0, at)), severity: 'high', confidence: 'medium', detail: `The "${k}" script downloads or evaluates code at install time.` });
        }
      } catch {
        /* invalid JSON: nothing to check */
      }
    }
    if (/^requirements|^constraints/.test(name)) {
      add(/^\s*--extra-index-url\s+\S+/gm, { kind: 'insecure-registry', severity: 'medium', confidence: 'medium', detail: '--extra-index-url lets a public package with the same name override a private one (dependency confusion).' });
      add(/^\s*(?:-i|--index-url|--extra-index-url|-f|--find-links)\s+http:\/\/\S+/gm, { kind: 'insecure-registry', severity: 'high', confidence: 'high', detail: 'Packages are downloaded over plain http.' });
      add(/^\s*--trusted-host\s+\S+/gm, { kind: 'insecure-registry', severity: 'medium', confidence: 'high', detail: '--trusted-host disables TLS verification for that index.' });
    }
    if (name === 'pyproject.toml' || name === 'pipfile') {
      add(/^\s*url\s*=\s*["']http:\/\/[^"']+/gm, { kind: 'insecure-registry', severity: 'high', confidence: 'high', detail: 'A package source uses plain http.' });
      add(/^\s*verify_ssl\s*=\s*false/gim, { kind: 'insecure-registry', severity: 'high', confidence: 'high', detail: 'TLS verification is disabled for a package source.' });
    }
    if (name === '.npmrc' || name === '.yarnrc' || name === '.yarnrc.yml' || name === '.pypirc' || name === 'pip.conf') {
      add(/(?:^|\s)(?:registry|npmRegistryServer|index-url|extra-index-url|repository)\s*[=:]\s*["']?http:\/\//gim, { kind: 'insecure-registry', severity: 'high', confidence: 'high', detail: 'The package registry is configured over plain http.' });
      add(/^\s*(?:strict-ssl\s*=\s*false|enableStrictSsl\s*:\s*false|trusted-host\s*=)/gim, { kind: 'insecure-registry', severity: 'medium', confidence: 'high', detail: 'TLS verification for the registry is disabled.' });
      add(/(?:_authToken|_auth|npmAuthToken|password)\s*[=:]\s*["']?(?!\$\{)[^\s"'$]{8,}/gim, { kind: 'insecure-registry', severity: 'high', confidence: 'high', title: 'Registry token committed in package manager config', detail: 'A registry token or password is written in this file instead of an environment variable.' });
    }
    for (const d of dependenciesOf(file)) {
      if (d.remote) {
        const http = /^http:\/\//.test(d.remote);
        const pinned = /#[0-9a-f]{40}\b|@[0-9a-f]{40}\b|\.(?:tgz|tar\.gz|whl|zip)(?:#sha256=[0-9a-f]{64})?$/i.test(d.remote) && !http;
        if (!pinned)
          hits.push({ kind: 'remote-dependency', line: d.line, severity: http ? 'high' : 'low', confidence: 'high', detail: `${d.name} is installed from ${http ? 'a plain-http URL' : 'a URL / git reference that is not pinned to a commit hash'}.` });
      }
    }
    return dedupe(hits);
  },

  runProject(ctx: ScanContext): ProjectHit[] {
    const hits: ProjectHit[] = [];
    const deps = allDependencies(ctx.files);
    if (deps.length === 0) return hits;

    // Group by ecosystem + name; lock versions win over manifest ranges.
    const byPkg = new Map<string, Dependency[]>();
    for (const d of deps) {
      const k = `${d.ecosystem}:${d.name.toLowerCase()}`;
      byPkg.set(k, [...(byPkg.get(k) ?? []), d]);
    }
    const lockDirs = new Set(deps.filter((d) => d.source === 'lock').map((d) => `${d.ecosystem}:${dirOf(d.file)}`));
    const hasLock = (d: Dependency) => lockDirs.has(`${d.ecosystem}:${dirOf(d.file)}`) || lockDirs.has(`${d.ecosystem}:`);

    for (const [key, list] of byPkg) {
      const manifest = list.filter((d) => d.source === 'manifest');
      const locks = list.filter((d) => d.source === 'lock');
      const primary = manifest[0] ?? locks[0];
      const nameLc = primary.name.toLowerCase();
      const usage = findUsage(ctx, primary);
      const usedNote = usage ? [{ file: usage.file, line: usage.line, note: `${primary.name} is imported here` }] : [];
      const lockRel = (vs: Dependency[]) => vs.filter((d) => d !== primary).map((d) => ({ file: d.file, line: d.line, note: `${d.source === 'lock' ? 'locked' : 'declared'} as ${d.spec}` }));

      // 1. Known malicious names / compromised versions
      const mal = MALICIOUS_PACKAGES.find((m) => m.ecosystem === primary.ecosystem && m.names.includes(nameLc));
      if (mal) {
        hits.push({ file: primary.file, line: primary.line, kind: 'malicious-package', severity: 'critical', confidence: 'high', detail: `"${primary.name}" is a ${mal.note}.`, related: [...lockRel(list), ...usedNote], groupKey: key });
        continue;
      }
      const comp = COMPROMISED_VERSIONS.find((c) => c.ecosystem === primary.ecosystem && c.name === nameLc);
      if (comp) {
        const bad = list.filter((d) => d.version && comp.versions.includes(d.version));
        if (bad.length)
          hits.push({ file: bad[0].file, line: bad[0].line, kind: 'compromised-release', severity: 'critical', confidence: 'high', detail: `${primary.name}@${bad[0].version} ${comp.note}.`, related: [...lockRel(list.filter((d) => d !== bad[0])), ...usedNote], groupKey: key });
      }

      // 2. Advisories
      const advisories = ADVISORIES.filter((a) => a.ecosystem === primary.ecosystem && a.name === nameLc);
      if (advisories.length) {
        const exact = [...new Set((locks.length ? locks : manifest).map((d) => d.version).filter((v): v is string => !!v))];
        const candidates: { version: string; from: 'resolved' | 'range'; dep: Dependency }[] = exact.length
          ? exact.map((v) => ({ version: v, from: 'resolved' as const, dep: (locks.length ? locks : manifest).find((d) => d.version === v)! }))
          : manifest.filter((d) => d.minVersion).map((d) => ({ version: d.minVersion!, from: 'range' as const, dep: d }));
        for (const c of candidates) {
          const hitAdv = advisories.filter((a) => {
            if (!affected(a, c.version)) return false;
            if (c.from === 'resolved') return true;
            const fix = fixedFor([a], c.version);
            return !fix || !fixReachable(c.dep.spec, c.version, fix);
          });
          if (!hitAdv.length) continue;
          const sev = hitAdv.map((a) => a.severity).reduce(worst);
          const dev = list.every((d) => d.dev);
          const fixed = fixedFor(hitAdv, c.version);
          const at = manifest[0] ?? c.dep;
          hits.push({
            file: at.file,
            line: at.line,
            kind: 'vulnerable-version',
            severity: dev ? lower(sev) : sev,
            confidence: c.from === 'resolved' ? 'high' : 'medium',
            title: `${primary.name} ${c.version}: ${hitAdv[0].id}${hitAdv.length > 1 ? ` (+${hitAdv.length - 1} more)` : ''}`,
            detail:
              `${primary.name} ${c.from === 'resolved' ? `resolves to ${c.version}` : `is declared as "${at.spec}", which allows ${c.version}`} — ` +
              hitAdv.map((a) => `${a.id}: ${a.summary}`).join('; ') +
              `.${fixed ? ` Fixed in ${fixed}.` : ' No fixed version: replace the package.'}${dev ? ' Dev dependency only (lower impact unless used at runtime).' : ''}` +
              ` Source: LeakLens bundled advisory list (${ADVISORY_DATA_AS_OF}).`,
            related: [...(c.dep !== at ? [{ file: c.dep.file, line: c.dep.line, note: `lock file resolves ${primary.name} to ${c.version}` }] : []), ...usedNote],
            groupKey: `${key}:vuln`,
          });
        }
      }

      // 3. Deprecated / confused / look-alike
      const dep = DEPRECATED.find((x) => x.ecosystem === primary.ecosystem && x.name === nameLc);
      if (dep && primary.source === 'manifest') hits.push({ file: primary.file, line: primary.line, kind: 'deprecated-package', severity: 'medium', confidence: 'high', detail: `${primary.name}: ${dep.note}.`, related: usedNote, groupKey: key });
      if (primary.source === 'manifest' && !advisories.length && !dep) {
        const like = lookalikeOf(primary);
        if (like) hits.push({ file: primary.file, line: primary.line, kind: 'lookalike-package', severity: 'high', confidence: 'medium', detail: `"${primary.name}" is very close to the popular package "${like}".`, related: usedNote, groupKey: key });
      }

      // 4. Unpinned with no lock file
      for (const d of manifest) {
        if (d.remote || hasLock(d)) continue;
        if (d.ecosystem === 'npm' && /^(?:\*|latest|x|)$/.test(d.spec.trim()))
          hits.push({ file: d.file, line: d.line, kind: 'unpinned-dependency', severity: 'medium', confidence: 'high', detail: `${d.name} is declared as "${d.spec || '(empty)'}".`, groupKey: `unpinned:${d.file}` });
        if (d.ecosystem === 'pypi' && (d.spec === '*' || d.spec === '') && /requirements|Pipfile$/i.test(d.file))
          hits.push({ file: d.file, line: d.line, kind: 'unpinned-dependency', severity: 'low', confidence: 'high', detail: `${d.name} has no version constraint.`, groupKey: `unpinned:${d.file}` });
      }
    }

    // 5. Manifests with no lock file in the project
    const manifestFiles = new Map<string, Dependency>();
    for (const d of deps) if (d.source === 'manifest' && (d.ecosystem === 'npm' || d.ecosystem === 'pypi') && !d.dev && !manifestFiles.has(d.file)) manifestFiles.set(d.file, d);
    const lockPaths = ctx.allPaths.filter((p) => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock)$/.test(p));
    for (const [file, d] of manifestFiles) {
      if (d.ecosystem === 'pypi' && /requirements|constraints/i.test(file)) continue; // plain pip has no lock file; unpinned lines are reported separately
      const dir = dirOf(file);
      const want = d.ecosystem === 'npm' ? /package-lock|shrinkwrap|yarn\.lock|pnpm-lock|bun\.lock/ : /poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock/;
      if (lockPaths.some((p) => want.test(p) && (dirOf(p) === dir || dir.startsWith(dirOf(p) + '/') || dirOf(p) === ''))) continue;
      hits.push({ file, line: 1, kind: 'missing-lockfile', severity: 'low', confidence: 'medium', detail: `No ${d.ecosystem === 'npm' ? 'npm/yarn/pnpm' : 'Python'} lock file was found next to ${file}.` });
    }

    // 6. npm imports not declared in any package.json
    const npmDeclared = new Set(deps.filter((d) => d.ecosystem === 'npm').map((d) => d.name));
    const hasPkgJson = ctx.files.some((f) => /(?:^|\/)package\.json$/.test(f.path));
    const workspace = ctx.files.some((f) => /(?:^|\/)package\.json$/.test(f.path) && /"workspaces"/.test(f.content)) || ctx.allPaths.some((p) => /pnpm-workspace\.yaml$|lerna\.json$|nx\.json$|turbo\.json$/.test(p));
    const npmLocked = deps.some((d) => d.ecosystem === 'npm' && d.source === 'lock');
    if (hasPkgJson && !workspace) {
      const aliases = perScan(ctx, 'tsAliases', () =>
        ctx.files.filter((f) => /(?:^|\/)(?:ts|js)config[\w.]*\.json$/.test(f.path)).flatMap((f) => [...f.content.matchAll(/"([^"*]+)\/?\*?"\s*:\s*\[/g)].map((m) => m[1].replace(/\/$/, ''))),
      );
      const reported = new Set<string>();
      for (const f of ctx.files) {
        if (f.kind !== 'js' || /(?:^|\/)supabase\/functions\//.test(f.path)) continue;
        for (const m of matchAll(/(?:\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s+)['"]((?:@[\w.-]+\/)?[\w.-]+)(?:\/[^'"]*)?['"]/gm, f.code)) {
          const pkg = m[1];
          if (pkg.startsWith('.') || pkg.startsWith('node:') || NODE_BUILTINS.has(pkg) || npmDeclared.has(pkg) || reported.has(pkg)) continue;
          if (/^(?:@\/|~|#|virtual:|astro:|\$app|\$lib|\$env|bun:|cloudflare:|next\/|react\/)/.test(pkg) || aliases.some((a) => a && (pkg === a || pkg.startsWith(a)))) continue;
          if (/^(?:@types\/|@\w+$)/.test(pkg) || /^https?:|^jsr:|^npm:/.test(pkg)) continue;
          const like = lookalikeOf({ ecosystem: 'npm', name: pkg, spec: '', file: f.path, line: 1, source: 'manifest' });
          // Without a look-alike signal, only report when a lock file exists and the package is in neither
          // manifest nor lock: a partial package.json alone is too weak a signal.
          if (!like && !npmLocked) continue;
          reported.add(pkg);
          hits.push({
            file: f.path,
            line: lineAt(f, m.index),
            kind: 'undeclared-import',
            severity: like ? 'high' : 'low',
            confidence: like ? 'medium' : 'low',
            detail: `"${pkg}" is imported but is not in any scanned package.json${npmLocked ? ' or lock file' : ''}${like ? `, and it looks like the popular package "${like}"` : ''}.`,
          });
        }
      }
    }
    return hits;
  },
};
