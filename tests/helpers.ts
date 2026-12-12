import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { classifyPath, isFileKind } from '../src/scanner/files';
import { scan } from '../src/scanner/engine';
import type { FileKind, SkippedFile, SourceFile } from '../src/scanner/types';

export const SAMPLE = join(__dirname, '..', 'sample-project');

export function loadDir(dir: string, skipped: SkippedFile[] = []): SourceFile[] {
  const out: SourceFile[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else {
        const path = relative(dir, p).replace(/\\/g, '/');
        const kind = classifyPath(path);
        if (isFileKind(kind)) out.push({ path, kind: kind as FileKind, content: readFileSync(p, 'utf8') });
        else skipped.push({ path, reason: kind as SkippedFile['reason'] });
      }
    }
  };
  walk(dir);
  return out;
}

export const scanDir = (dir: string) => {
  const skipped: SkippedFile[] = [];
  return scan(loadDir(dir, skipped), { skipped });
};
export const scanSource = (path: string, content: string, kind: FileKind = 'js') => scan([{ path, kind, content }]);
