/** Known credential formats. Shared by the secrets rule and by global snippet masking. */
export interface SecretPattern {
  name: string;
  regex: RegExp; // must be global; group 0 is the secret
  /** live/production credential → critical; test keys → medium */
  severity: 'critical' | 'high' | 'medium';
}

export const SECRET_PATTERNS: SecretPattern[] = [
  { name: 'Private key block', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g, severity: 'critical' },
  { name: 'AWS access key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, severity: 'critical' },
  { name: 'Azure storage connection string', regex: /AccountKey=[A-Za-z0-9+/=]{40,}/g, severity: 'critical' },
  { name: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/g, severity: 'critical' },
  { name: 'Stripe / Clerk live secret key', regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g, severity: 'critical' },
  { name: 'Stripe / Clerk test secret key', regex: /\b(?:sk|rk)_test_[0-9a-zA-Z]{20,}\b/g, severity: 'medium' },
  { name: 'Stripe webhook signing secret', regex: /\bwhsec_[A-Za-z0-9]{24,}\b/g, severity: 'high' },
  { name: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g, severity: 'critical' },
  { name: 'OpenAI / DeepSeek API key', regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g, severity: 'critical' },
  { name: 'Groq API key', regex: /\bgsk_[A-Za-z0-9]{40,}\b/g, severity: 'critical' },
  { name: 'xAI API key', regex: /\bxai-[A-Za-z0-9]{40,}\b/g, severity: 'critical' },
  { name: 'Perplexity API key', regex: /\bpplx-[A-Za-z0-9]{40,}\b/g, severity: 'high' },
  { name: 'Hugging Face token', regex: /\bhf_[A-Za-z0-9]{30,}\b/g, severity: 'high' },
  { name: 'Replicate API token', regex: /\br8_[A-Za-z0-9]{30,}\b/g, severity: 'high' },
  { name: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, severity: 'high' },
  { name: 'Google OAuth client secret', regex: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, severity: 'high' },
  { name: 'Slack token', regex: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g, severity: 'critical' },
  { name: 'Slack webhook URL', regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{16,}/g, severity: 'high' },
  { name: 'Discord webhook URL', regex: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]{30,}/g, severity: 'high' },
  { name: 'Telegram bot token', regex: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, severity: 'high' },
  { name: 'SendGrid API key', regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, severity: 'critical' },
  { name: 'Resend API key', regex: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b/g, severity: 'high' },
  { name: 'Mailgun API key', regex: /\bkey-[0-9a-f]{32}\b/g, severity: 'high' },
  { name: 'Twilio API key', regex: /\bSK[0-9a-fA-F]{32}\b/g, severity: 'high' },
  { name: 'npm access token', regex: /\bnpm_[A-Za-z0-9]{36}\b/g, severity: 'critical' },
  { name: 'PyPI token', regex: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g, severity: 'critical' },
  { name: 'DigitalOcean token', regex: /\bdop_v1_[a-f0-9]{64}\b/g, severity: 'critical' },
  { name: 'Shopify access token', regex: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, severity: 'critical' },
  { name: 'Mapbox secret token', regex: /\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/g, severity: 'high' },
  { name: 'JSON Web Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, severity: 'high' },
  { name: 'Credentials in connection URL', regex: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@'"`]+:([^\s@/'"`$]{3,})@[^\s'"`]+/g, severity: 'high' },
];

/** Decode a JWT payload (no verification) to recognise Supabase anon/service_role keys. */
export function jwtRole(token: string): string | null {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = JSON.parse(globalThis.atob(part + '='.repeat((4 - (part.length % 4)) % 4)));
    return typeof json.role === 'string' ? json.role : null;
  } catch {
    return null;
  }
}

/** Names that suggest a value is a credential. */
export const SENSITIVE_NAME =
  /(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|private[_-]?key|client[_-]?secret|access[_-]?key|auth[_-]?key|credentials?|signing[_-]?key|encryption[_-]?key|webhook[_-]?secret|db[_-]?pass|service[_-]?role|bearer)/i;

/** Names that look sensitive but usually are not secrets. */
const NON_SECRET_NAME = /(?:token[_-]?(?:url|uri|endpoint|type|expir|ttl|length|name|header|key[_-]?name)|password[_-]?(?:field|label|placeholder|min|max|length|policy|reset|hint|regex)|public[_-]?key|publishable|secret[_-]?name|_length$|_ttl$)/i;

const PLACEHOLDER =
  /^(?:x+|\*+|\.+|-+|0+|1234.*|changeme|change[_-]?me|password|secret|token|test|testing|example|sample|dummy|fake|placeholder|none|null|undefined|todo|tbd|redacted|your[_-].*|my[_-].*|<.*>|\{.*\}|\$\{.*\}|\[.*\]|%.*%|enter[_-].*|insert[_-].*|replace[_-].*|.*[_-]here|xxx.*|.*xxxx.*)$/i;

export function isSensitiveName(name: string): boolean {
  return SENSITIVE_NAME.test(name) && !NON_SECRET_NAME.test(name);
}

/** Heuristic: does this literal look like a real secret value rather than a placeholder or a word? */
export function looksLikeSecretValue(value: string): boolean {
  const v = value.trim();
  if (v.length < 8 || v.length > 500) return false;
  if (PLACEHOLDER.test(v)) return false;
  if (/^(?:https?:\/\/|\/|\.\/|\.\.\/)/.test(v) && !/:\/\/[^/]*:[^/]*@/.test(v)) return false; // URLs/paths
  if (/\s/.test(v) && v.split(/\s+/).length > 2) return false; // prose
  if (/\s/.test(v) && /^[A-Za-z][A-Za-z\s'’.,:-]*$/.test(v)) return false; // UI label, e.g. "Access token"
  if (/^process\.env|^import\.meta\.env/.test(v)) return false;
  if (/^[a-z]+(?:[._-][a-z]+)*$/.test(v)) return false; // plain lowercase words, e.g. "user.password"
  if (new Set(v).size < 5) return false; // aaaaaaaa, 11111111
  return true;
}

/** Mask a secret: keep a short prefix so users can identify which key it was. */
export function maskValue(value: string): string {
  if (value.length <= 8) return '•'.repeat(8);
  const keep = Math.min(4, Math.floor(value.length / 6));
  return value.slice(0, keep) + '•'.repeat(Math.min(16, value.length - keep)) + ` [masked, ${value.length} chars]`;
}

const GENERIC_ASSIGN =
  /((["']?)([A-Za-z_$][\w$.-]*)\2\s*(?:=|:|\?\?=|\|\|=)\s*)(["'`])([^"'`\n]{8,500})\4/g;
const ENV_ASSIGN = /^(\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*)(["']?)([^\n#"']*?)\3\s*(?:#.*)?$/gm;

/**
 * Replace anything that looks like a credential with a masked form.
 * Used on every snippet, prompt and export so secrets never leave in plain text.
 */
const SIGNING_KEY_POSITIONS: RegExp[] = [
  // os.getenv("JWT_SECRET", "fallback") / os.environ.get(...)
  /((?:getenv|environ\s*\.\s*get)\s*\(\s*["'][^"']*(?:SECRET|KEY|TOKEN|PASSWORD|PASS)[^"']*["']\s*,\s*)(["'])([^"'\n]+)\2/gi,
  // process.env.JWT_SECRET || 'fallback'
  /(process\.env\.\w*(?:SECRET|KEY|TOKEN|PASSWORD|PASS)\w*\s*(?:\|\||\?\?)\s*)(['"`])([^'"`\n]+)\2/gi,
  // jwt.sign(payload, 'key') / jwt.verify(token, 'key') / jwt.encode(payload, "key") / jwt.decode(token, "key")
  /(\bjwt\s*\.\s*(?:sign|verify|encode|decode)\s*\((?:\{[^{}]*\}|\([^()]*\)|[^,(){}])*,\s*(?:key\s*=\s*)?)(['"`])([^'"`\n]+)\2/g,
  // SECRET_KEY = "..." / app.config["SECRET_KEY"] = "..." / JWT_SECRET_KEY
  /(\b(?:SECRET_KEY|JWT_SECRET(?:_KEY)?|SIGNING_KEY)["']?\s*\]?\s*[:=]\s*)(["'])([^"'\n]+)\2/g,
  // session({ secret: '...' })
  /(\bsecret\s*:\s*)(['"`])([^'"`\n]+)\2/g,
];

export function maskSecretsInText(text: string): string {
  let out = text;
  for (const p of SECRET_PATTERNS) {
    out = out.replace(new RegExp(p.regex.source, p.regex.flags), (m, g1?: unknown) => {
      if (p.name === 'Private key block') return m; // header line only; body lines handled below
      if (p.name === 'Credentials in connection URL' && typeof g1 === 'string') return m.replace(g1, maskValue(g1));
      return maskValue(m);
    });
  }
  // Signing keys in key positions are masked whatever they look like (weak defaults are still keys).
  for (const re of SIGNING_KEY_POSITIONS) {
    out = out.replace(re, (m, pre: string, quote: string, value: string) => (value.includes('•') || value.length < 3 ? m : `${pre}${quote}${maskValue(value)}${quote}`));
  }
  out = out.replace(GENERIC_ASSIGN, (m, pre: string, _q: string, name: string, quote: string, value: string) => {
    if (!isSensitiveName(name) || !looksLikeSecretValue(value) || value.includes('•')) return m;
    return `${pre}${quote}${maskValue(value)}${quote}`;
  });
  out = out.replace(ENV_ASSIGN, (m, pre: string, name: string, quote: string, value: string) => {
    if (!/^[^\s()[\];{},]+$/.test(value)) return m; // code expression, not a raw value
    if (!isSensitiveName(name) || !looksLikeSecretValue(value) || value.includes('•')) return m;
    return `${pre}${quote}${maskValue(value)}${quote}`;
  });
  // Unquoted YAML/TOML/INI values: `api_key: abc123...`
  out = out.replace(/^(\s*-?\s*["']?([A-Za-z_][\w.-]*)["']?\s*[:=]\s*)([^\s#'"]{8,500})\s*$/gm, (m, pre: string, name: string, value: string) => {
    if (!/^[^\s()[\];{},]+$/.test(value) || !isSensitiveName(name) || !looksLikeSecretValue(value) || value.includes('•')) return m;
    return `${pre}${maskValue(value)}`;
  });
  // Base64-ish private key body lines
  out = out.replace(/^([\s"'`]*)([A-Za-z0-9+/]{40,}={0,2})(\\n)?([\s"'`,]*)$/gm, (_m, a, body, nl = '', b) => `${a}${maskValue(body)}${nl}${b}`);
  return out;
}
