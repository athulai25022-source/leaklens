import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { intake, type InputFile } from '../src/scanner/files';
import { scan } from '../src/scanner/engine';
import { compareScans } from '../src/scanner/compare';

/** Load a folder the way the browser does: every file, then the real intake filter. */
export function inputsFrom(dir: string): InputFile[] {
  const out: InputFile[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else out.push({ path: relative(dir, p).replace(/\\/g, '/'), size: st.size, read: async () => new TextDecoder().decode(readFileSync(p)) });
    }
  };
  walk(dir);
  return out;
}

export async function scanFolder(dir: string) {
  const { files, skipped } = await intake(inputsFrom(dir));
  return scan(files, { skipped });
}

export { compareScans };
