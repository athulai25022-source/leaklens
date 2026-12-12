import type { FileKind, SkipReason, SkippedFile, SourceFile } from './types';

export const MAX_FILE_BYTES = 1024 * 1024; // 1 MB
/** lock files are often several MB and are only pattern-matched line by line */
export const MAX_DEPS_BYTES = 12 * 1024 * 1024;
export const MAX_FILES = 5000;

const EXCLUDED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', '.output', '.svelte-kit', '.vercel',
  '.netlify', 'coverage', '.turbo', '.cache', '.parcel-cache', 'vendor', 'bower_components', '.expo',
  '.yarn', '.pnpm-store', 'storybook-static', '__pycache__', '.venv', 'venv', 'target', '.idea', '.vscode',
  'site-packages', '.tox', '.eggs', '.mypy_cache', '.pytest_cache', '.ruff_cache', 'htmlcov', 'staticfiles',
  '.angular', '.astro', '.wrangler', '.firebase', 'Pods', '.gradle',
]);

/** Dependency manifests and text lock files. */
const DEPS_FILES =
  /^(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements(?:[-_.][\w.-]+)?\.(?:txt|in)|constraints\.txt|pyproject\.toml|Pipfile|Pipfile\.lock|poetry\.lock|uv\.lock|go\.mod|Gemfile|Gemfile\.lock|composer\.json|composer\.lock|Cargo\.toml|Cargo\.lock|pubspec\.yaml|Podfile|Podfile\.lock)$/i;
const BINARY_LOCKS = /^(?:bun\.lockb|go\.sum)$/i;
const MEDIA = /\.(?:png|jpe?g|gif|webp|avif|bmp|ico|svg|tiff?|heic|psd|ai|sketch|fig|mp3|wav|ogg|flac|m4a|aac|mp4|mov|avi|mkv|webm|woff2?|ttf|otf|eot|pdf|lottie)$/i;
const OTHER_SOURCE = /\.(?:go|rb|php|java|kt|kts|scala|swift|m|mm|dart|cs|fs|vb|rs|ex|exs|erl|clj|lua|pl|r|sh|bash|zsh|ps1|psm1|bat|cmd|groovy)$/i;

const JS_EXT = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i;

export function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.?\/+/, '');
}

/** Classify a path. Returns a kind to scan, or a reason to skip (without reading the file). */
export function classifyPath(path: string): FileKind | SkipReason {
  const p = normalizePath(path);
  const parts = p.split('/');
  const name = parts[parts.length - 1];
  if (parts.slice(0, -1).some((d) => EXCLUDED_DIRS.has(d))) return 'excluded-folder';
  if (BINARY_LOCKS.test(name)) return 'unsupported-type';
  if (DEPS_FILES.test(name)) return 'deps';
  if (MEDIA.test(name)) return 'media';
  if (/^\.env(?:\..+)?$/i.test(name) || /\.env$/i.test(name)) return 'env';
  if (/\.d\.ts$/i.test(name)) return 'unsupported-type';
  if (/\.min\.[cm]?js$/i.test(name) || /\.(?:bundle|chunk)\.[cm]?js$/i.test(name)) return 'minified';
  if (JS_EXT.test(name)) return 'js';
  if (/\.pyw?$/i.test(name)) return 'py';
  if (/\.plist$/i.test(name)) return 'mobile';
  if (/\.(?:sqlite3?|db|mdb|accdb|dump|bak|pem|key|p12|pfx|jks|keystore|ppk|kdbx|der|crt|cer|asc|gpg)$/i.test(name) || /^id_(?:rsa|dsa|ecdsa|ed25519)$/.test(name)) return 'unsupported-type';
  if (/^(?:database|storage)\.rules\.json$/i.test(name)) return 'rules';
  if (/^google-services\.json$/i.test(name)) return 'mobile';
  if (/\.tfvars\.json$/i.test(name)) return 'iac';
  if (/\.json$/i.test(name)) return 'json';
  if (/^(?:gradle|local)\.properties$/i.test(name)) return 'mobile';
  if (/\.(?:ya?ml|toml|ini|cfg|conf|properties)$/i.test(name) || /^(?:Dockerfile(?:\..+)?|\.npmrc|\.pypirc|\.gitignore|\.dockerignore|Procfile)$/i.test(name)) return 'config';
  if (/\.(?:html?|jinja2?|j2|ejs|hbs|handlebars|njk|liquid)$/i.test(name)) return 'template';
  if (/\.sql$/i.test(name)) return 'sql';
  if (/\.rules$/i.test(name) || /^(?:database\.rules|storage\.rules)\.json$/i.test(name)) return 'rules';
  if (/^AndroidManifest\.xml$|^network_security_config\.xml$|^strings\.xml$|\.xcconfig$|\.plist$|\.gradle(?:\.kts)?$|^(?:gradle|local)\.properties$|\.entitlements$|^google-services\.json$|^GoogleService-Info\.plist$/i.test(name)) return 'mobile';
  if (/\.(?:tf|tfvars|hcl|bicep)$/i.test(name) || /\.tfvars\.json$/i.test(name)) return 'iac';
  if (/^(?:nginx|httpd|apache2?|default|site)\.conf$|\.htaccess$|^Caddyfile$|^Vagrantfile$|^Makefile$|^Jenkinsfile$/i.test(name)) return 'config';
  if (OTHER_SOURCE.test(name)) return 'source';
  return 'unsupported-type';
}

const KINDS: readonly string[] = ['js', 'py', 'json', 'env', 'config', 'template', 'sql', 'rules', 'deps', 'mobile', 'iac', 'source'];
export const isFileKind = (c: string): c is FileKind => KINDS.includes(c);

/** Text looks binary if it contains NUL bytes or many replacement chars. */
export function looksBinary(text: string): boolean {
  const sample = text.slice(0, 8000);
  if (sample.includes('\u0000')) return true;
  const bad = (sample.match(/�/g) ?? []).length;
  return sample.length > 0 && bad / sample.length > 0.02;
}

export function looksMinified(text: string): boolean {
  const lines = text.split('\n');
  if (lines.length > 5) {
    const long = lines.filter((l) => l.length > 1000).length;
    return long / lines.length > 0.2;
  }
  return text.length > 5000 && lines.some((l) => l.length > 5000);
}

export interface InputFile {
  path: string;
  size: number;
  read: () => Promise<string>;
}

export interface IntakeResult {
  files: SourceFile[];
  skipped: SkippedFile[];
}

/** Filter and read files. Unsupported and excluded files are skipped without reading their content. */
export async function intake(inputs: InputFile[], onProgress?: (done: number, total: number) => void): Promise<IntakeResult> {
  const files: SourceFile[] = [];
  const skipped: SkippedFile[] = [];
  const candidates: { input: InputFile; kind: FileKind; path: string }[] = [];
  const seen = new Set<string>();

  for (const input of inputs) {
    const path = normalizePath(input.path);
    if (seen.has(path)) continue;
    seen.add(path);
    const c = classifyPath(path);
    if (isFileKind(c)) {
      if (input.size > (c === 'deps' ? MAX_DEPS_BYTES : MAX_FILE_BYTES)) skipped.push({ path, reason: 'too-large' });
      else if (input.size === 0) skipped.push({ path, reason: 'empty' });
      else if (candidates.length >= MAX_FILES) skipped.push({ path, reason: 'file-limit' });
      else candidates.push({ input, kind: c, path });
    } else {
      skipped.push({ path, reason: c });
    }
  }

  for (let i = 0; i < candidates.length; i++) {
    const { input, kind, path } = candidates[i];
    try {
      const text = await input.read();
      if (text.trim() === '') skipped.push({ path, reason: 'empty' });
      else if (looksBinary(text)) skipped.push({ path, reason: 'binary' });
      else if (kind === 'js' && looksMinified(text)) skipped.push({ path, reason: 'minified' });
      else files.push({ path, kind, content: text });
    } catch {
      skipped.push({ path, reason: 'unreadable' });
    }
    onProgress?.(i + 1, candidates.length);
  }
  return { files, skipped };
}

export const SKIP_REASON_LABEL: Record<SkipReason, string> = {
  'excluded-folder': 'Dependency / build / tooling folder',
  'unsupported-type': 'File type not scanned',
  media: 'Image, audio, video or font',
  binary: 'Binary content',
  'too-large': `Larger than ${MAX_FILE_BYTES / 1024 / 1024} MB`,
  minified: 'Minified or bundled code',
  empty: 'Empty file',
  unreadable: 'Could not be read',
  'file-limit': `Over the ${MAX_FILES}-file limit`,
};
