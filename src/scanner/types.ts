export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Confidence = 'high' | 'medium' | 'low';
/**
 * js: JavaScript/TypeScript (+ .vue/.svelte/.astro), py: Python, json, env: .env files,
 * config: YAML/TOML/INI/Dockerfile/compose/CI workflows/nginx/.npmrc/.gitignore,
 * template: HTML/Jinja/EJS/Handlebars, sql: SQL migrations/dumps, rules: Firebase security rules,
 * deps: dependency manifests and lock files, mobile: AndroidManifest/Info.plist/gradle,
 * iac: Terraform/HCL/Bicep, source: other languages (Go, Ruby, PHP, Java, Kotlin, Swift, Dart, C#, Rust, shell).
 */
export type FileKind = 'js' | 'py' | 'json' | 'env' | 'config' | 'template' | 'sql' | 'rules' | 'deps' | 'mobile' | 'iac' | 'source';

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];

/** A text file accepted for scanning. Content stays in memory only and is never executed. */
export interface SourceFile {
  path: string;
  kind: FileKind;
  content: string;
}

export interface StringLiteral {
  /** ' " ` or Python triple quotes ''' """ */
  quote: string;
  /** Python string prefix (f, r, b, rf...) */
  prefix?: string;
  /** offset of the opening quote */
  start: number;
  /** offset just past the closing quote */
  end: number;
  /** raw text between the quotes */
  value: string;
  /** JS template literal with ${...} or Python f-string with {...} */
  interpolated: boolean;
  /** template literal used as a tag argument, e.g. sql`...` */
  tagged: boolean;
}

/** Parsed view of one file, shared by all rules. */
export interface AnalyzedFile extends SourceFile {
  /** JS/TS: content with comments blanked out (offsets and newlines preserved). Others: content. */
  code: string;
  strings: StringLiteral[];
  lineStarts: number[];
  lines: string[];
}

export interface ScanContext {
  files: AnalyzedFile[];
  /** every uploaded path, including skipped ones (binary, media, excluded), for path-only checks */
  allPaths: string[];
  stack: StackInfo;
}

/** What the project appears to be built with (from manifests, imports and file names). */
export interface StackInfo {
  languages: { name: string; files: number }[];
  frameworks: string[];
  databases: string[];
  auth: string[];
  ai: string[];
  payments: string[];
  hosting: string[];
  mobile: string[];
  packageManagers: string[];
}

/** Another place in the project that belongs to the same issue. */
export interface RelatedLocation {
  file: string;
  line: number;
  /** why this location is related, e.g. "same key also appears here" */
  note: string;
  /** the masked source line, if the file was scanned */
  text?: string;
}

/** Human-facing explanation shared by every finding of one kind. */
export interface FindingContent {
  title: string;
  why: string;
  /** high-level steps, no exploit payloads */
  attackScenario: string[];
  fix: string[];
  secureBehaviour: string;
  test: string;
  /** what the agent should check to confirm the issue is real */
  verifyHint: string;
  references: { id: string; label: string }[];
}

/** What a rule reports. */
export interface RuleHit {
  kind: string;
  line: number;
  severity: Severity;
  confidence: Confidence;
  /** file-specific description of what was seen */
  detail: string;
  /** overrides the kind's title, e.g. "Possible hardcoded Stripe live secret key" */
  title?: string;
  /** other locations that are part of the same issue (other files allowed) */
  related?: { file: string; line: number; note: string }[];
  /**
   * hits of the same rule sharing a groupKey are merged into one finding (the most severe
   * becomes the primary location, the rest become related locations). Never put raw secrets here.
   */
  groupKey?: string;
}

/** A hit reported by a project-wide check; it names its own file (which may not have been scanned). */
export interface ProjectHit extends RuleHit {
  file: string;
}

export interface Rule {
  id: string;
  name: string;
  summary: string;
  kinds: Record<string, FindingContent>;
  appliesTo: FileKind[];
  run(file: AnalyzedFile, ctx: ScanContext): RuleHit[];
  /** optional project-wide pass, run once after every file (path-only and cross-file checks) */
  runProject?(ctx: ScanContext): ProjectHit[];
}

export interface SnippetLine {
  number: number;
  text: string;
  highlight: boolean;
}

export interface Finding extends FindingContent {
  id: string;
  ruleId: string;
  ruleName: string;
  kind: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  detail: string;
  /** masked, never contains raw secret values */
  snippet: SnippetLine[];
  /** stable key used to compare scans */
  fingerprint: string;
  isSecret: boolean;
  /** other files/lines that are part of the same issue */
  related: RelatedLocation[];
}

export type SkipReason =
  | 'excluded-folder'
  | 'unsupported-type'
  | 'media'
  | 'binary'
  | 'too-large'
  | 'minified'
  | 'empty'
  | 'unreadable'
  | 'file-limit';

export interface SkippedFile {
  path: string;
  reason: SkipReason;
}

export interface ScanResult {
  id: string;
  label: string;
  projectName: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  scannedFiles: { path: string; kind: FileKind; lines: number }[];
  skipped: SkippedFile[];
  findings: Finding[];
  stack: StackInfo;
  rulesRun: { id: string; name: string }[];
  /** files that failed inside a rule (rule errors are isolated per file) */
  errors: { path: string; ruleId: string; message: string }[];
}

export type ComparisonStatus = 'no-longer-detected' | 'still-present' | 'new' | 'file-not-rescanned';

export interface ComparisonEntry {
  status: ComparisonStatus;
  finding: Finding;
  /** for still-present: the matching finding in the new scan */
  current?: Finding;
}

export interface Comparison {
  baselineId: string;
  rescanId: string;
  entries: ComparisonEntry[];
  counts: Record<ComparisonStatus, number>;
}
