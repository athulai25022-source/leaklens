import type { AnalyzedFile, SourceFile, StringLiteral } from './types';

const REGEX_PREV_CHARS = new Set('(,=:[!&|?{};+-*%~^>'.split(''));
const REGEX_PREV_WORDS = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw',
  'case', 'do', 'else', 'yield', 'await',
]);
const isIdent = (c: string | undefined): boolean => {
  if (!c) return false;
  const k = c.charCodeAt(0);
  return (k >= 48 && k <= 57) || (k >= 65 && k <= 90) || (k >= 97 && k <= 122) || k === 95 || k === 36 || k > 127;
};
const isSpace = (c: string) => c === ' ' || c === '\n' || c === '\t' || c === '\r' || c === '\f' || c === '\v' || c === '\u00a0' || c === '\ufeff';

/**
 * Light-weight JS/TS lexer. It does not build an AST; it only:
 *  - blanks comments (keeping offsets and line breaks so line numbers stay correct)
 *  - records string / template literal spans
 * It is heuristic (e.g. JSX text containing quotes) but never throws.
 */
export function lexJs(src: string): { code: string; strings: StringLiteral[] } {
  const comments: [number, number][] = [];
  const strings: StringLiteral[] = [];
  const n = src.length;
  let lastSig = ''; // last significant (non-space, non-comment) char
  let lastSigEnd = -1;

  const blank = (from: number, to: number) => comments.push([from, Math.min(to, n)]);

  const prevWord = (): string => {
    let k = lastSigEnd;
    let w = '';
    while (k >= 0 && isIdent(src[k])) w = src[k--] + w;
    return w;
  };

  const regexAllowed = (): boolean => {
    if (lastSig === '') return true;
    if (lastSig === '<') return false; // JSX closing tag `</div>`
    if (REGEX_PREV_CHARS.has(lastSig)) return true;
    if (isIdent(lastSig)) return REGEX_PREV_WORDS.has(prevWord());
    return false;
  };

  const isTagPosition = (): boolean => {
    if (lastSig === ')' || lastSig === ']') return false; // call result templating is rare; treat as untagged
    if (!isIdent(lastSig)) return false;
    return !REGEX_PREV_WORDS.has(prevWord());
  };

  // Returns the index after the construct.
  function lexFrom(start: number, braceStop: boolean): number {
    let i = start;
    let depth = 0;
    while (i < n) {
      const c = src[i];
      const d = src[i + 1];
      if (c === '/' && d === '/') {
        let j = i;
        while (j < n && src[j] !== '\n') j++;
        blank(i, j);
        i = j;
        continue;
      }
      if (c === '/' && d === '*') {
        const close = src.indexOf('*/', i + 2);
        const j = close === -1 ? n : close + 2;
        blank(i, j);
        i = j;
        continue;
      }
      if (c === "'" || c === '"') {
        let j = i + 1;
        while (j < n && src[j] !== c && src[j] !== '\n') {
          if (src[j] === '\\') j++;
          j++;
        }
        const end = Math.min(j + 1, n);
        strings.push({ quote: c, start: i, end, value: src.slice(i + 1, j), interpolated: false, tagged: false });
        lastSig = c;
        lastSigEnd = end - 1;
        i = end;
        continue;
      }
      if (c === '`') {
        const tagged = isTagPosition();
        const lit: StringLiteral = { quote: '`', start: i, end: n, value: '', interpolated: false, tagged };
        strings.push(lit);
        let j = i + 1;
        while (j < n && src[j] !== '`') {
          if (src[j] === '\\') {
            j += 2;
            continue;
          }
          if (src[j] === '$' && src[j + 1] === '{') {
            lit.interpolated = true;
            lastSig = '{';
            lastSigEnd = j + 1;
            j = lexFrom(j + 2, true); // returns index after the closing }
            continue;
          }
          j++;
        }
        const end = Math.min(j + 1, n);
        lit.end = end;
        lit.value = src.slice(i + 1, j);
        lastSig = '`';
        lastSigEnd = end - 1;
        i = end;
        continue;
      }
      if (c === '/' && regexAllowed()) {
        let j = i + 1;
        let inClass = false;
        let ok = false;
        while (j < n && src[j] !== '\n') {
          const r = src[j];
          if (r === '\\') {
            j += 2;
            continue;
          }
          if (r === '[') inClass = true;
          else if (r === ']') inClass = false;
          else if (r === '/' && !inClass) {
            ok = true;
            break;
          }
          j++;
        }
        if (ok) {
          j++;
          while (j < n && /[a-z]/i.test(src[j])) j++;
          lastSig = ')'; // a regex literal behaves like a value
          lastSigEnd = j - 1;
          i = j;
          continue;
        }
      }
      if (braceStop) {
        if (c === '{') depth++;
        else if (c === '}') {
          if (depth === 0) return i + 1;
          depth--;
        }
      }
      if (!isSpace(c)) {
        lastSig = c;
        lastSigEnd = i;
      }
      i++;
    }
    return n;
  }

  lexFrom(0, false);
  strings.sort((a, b) => a.start - b.start);
  return { code: blankRanges(src, comments), strings };
}

/** Blank comment ranges with spaces, keeping line breaks. */
function blankRanges(src: string, ranges: [number, number][]): string {
  if (ranges.length === 0) return src;
  let code = '';
  let pos = 0;
  for (const [from, to] of ranges) {
    code += src.slice(pos, from) + src.slice(from, to).replace(/[^\r\n]/g, ' ');
    pos = to;
  }
  return code + src.slice(pos);
}

const PY_PREFIX = /^(?:[rRbBuUfF]|[rR][bBfF]|[bBfF][rR])$/;

/**
 * Light-weight Python lexer: blanks # comments and records string literals,
 * including triple-quoted strings and prefixes (f-strings are marked interpolated).
 */
export function lexPy(src: string): { code: string; strings: StringLiteral[] } {
  const comments: [number, number][] = [];
  const strings: StringLiteral[] = [];
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c === '#') {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      comments.push([i, j]);
      i = j;
      continue;
    }
    // string prefix (f, r, b, rf, ...) directly before a quote
    let q = -1;
    let prefix = '';
    if (c === '"' || c === "'") q = i;
    else if (/[rRbBuUfF]/.test(c) && !isIdent(src[i - 1])) {
      let j = i;
      while (j < n && j - i < 2 && /[rRbBuUfF]/.test(src[j])) j++;
      if ((src[j] === '"' || src[j] === "'") && PY_PREFIX.test(src.slice(i, j))) {
        q = j;
        prefix = src.slice(i, j);
      }
    }
    if (q !== -1) {
      const quote = src[q];
      const triple = src.startsWith(quote.repeat(3), q);
      const open = triple ? 3 : 1;
      let j = q + open;
      while (j < n) {
        if (src[j] === '\\') {
          j += 2;
          continue;
        }
        if (triple ? src.startsWith(quote.repeat(3), j) : src[j] === quote) break;
        if (!triple && src[j] === '\n') break;
        j++;
      }
      const value = src.slice(q + open, Math.min(j, n));
      const end = Math.min(j + (triple ? 3 : 1), n);
      const isF = /f/i.test(prefix);
      strings.push({
        quote: triple ? quote.repeat(3) : quote,
        prefix: prefix || undefined,
        start: i,
        end,
        value,
        interpolated: isF && /\{[^}]/.test(value.replace(/\{\{|\}\}/g, '')),
        tagged: false,
      });
      i = end;
      continue;
    }
    i++;
  }
  return { code: blankRanges(src, comments), strings };
}

/** Blank line comments for SQL (--) / config (#, ;) files. */
function stripLineComments(src: string, kind: 'sql' | 'config' | 'rules'): string {
  const re = kind === 'sql' ? /--[^\n]*|\/\*[\s\S]*?\*\//g : kind === 'rules' ? /\/\/[^\n]*|\/\*[\s\S]*?\*\//g : /^[ \t]*[#;][^\n]*/gm;
  return src.replace(re, (m) => m.replace(/[^\r\n]/g, ' '));
}

export function computeLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') starts.push(i + 1);
  return starts;
}

/** 1-based line number for an offset. */
export function lineAt(file: Pick<AnalyzedFile, 'lineStarts'>, offset: number): number {
  const s = file.lineStarts;
  let lo = 0;
  let hi = s.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (s[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function analyze(file: SourceFile): AnalyzedFile {
  const content = file.content.replace(/^﻿/, '');
  const base = { ...file, content, lineStarts: computeLineStarts(content), lines: content.split(/\r?\n/) };
  if (file.kind === 'js') {
    const { code, strings } = lexJs(content);
    return { ...base, code, strings };
  }
  if (file.kind === 'py') {
    const { code, strings } = lexPy(content);
    return { ...base, code, strings };
  }
  if (file.kind === 'sql' || file.kind === 'config' || file.kind === 'rules') {
    return { ...base, code: stripLineComments(content, file.kind), strings: [] };
  }
  return { ...base, code: content, strings: [] };
}

/** Index of the matching close bracket for the open bracket at `open`, skipping literals. -1 if none. */
export function matchBracket(file: AnalyzedFile, open: number, limit = 20000): number {
  const code = file.code;
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const stack: string[] = [];
  const literalAt = new Map<number, number>();
  for (let k = firstStringAtOrAfter(file, open); k < file.strings.length && file.strings[k].start < open + limit; k++) {
    literalAt.set(file.strings[k].start, file.strings[k].end);
  }
  const max = Math.min(code.length, open + limit);
  for (let i = open; i < max; i++) {
    const skip = literalAt.get(i);
    if (skip !== undefined) {
      i = skip - 1;
      continue;
    }
    const c = code[i];
    if (pairs[c]) stack.push(pairs[c]);
    else if (c === ')' || c === ']' || c === '}') {
      if (stack.pop() !== c) return -1;
      if (stack.length === 0) return i;
    }
  }
  return -1;
}

/** Text of a call's arguments given the offset of its "(" (comment-free code). */
export function callArgs(file: AnalyzedFile, openParen: number): string | null {
  const close = matchBracket(file, openParen);
  if (close === -1) return null;
  return file.code.slice(openParen + 1, close);
}

/** String literal starting exactly at (or first non-space after) the offset. */
export function literalAtOrAfter(file: AnalyzedFile, offset: number): StringLiteral | undefined {
  let i = offset;
  while (i < file.code.length && /\s/.test(file.code[i])) i++;
  const s = file.strings[firstStringAtOrAfter(file, i)];
  return s && s.start === i ? s : undefined;
}

/** Index of the first string literal starting at or after `offset` (strings are sorted by start). */
function firstStringAtOrAfter(file: AnalyzedFile, offset: number): number {
  let lo = 0;
  let hi = file.strings.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (file.strings[mid].start < offset) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
