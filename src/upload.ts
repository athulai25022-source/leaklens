import { normalizePath, type InputFile } from './scanner/files';

const SKIP_DIRS = /^(?:node_modules|\.git|dist|build|out|\.next|\.nuxt|coverage|\.turbo|\.cache|\.vercel|vendor)$/;

const toInput = (file: File, path: string): InputFile => ({
  path: normalizePath(path),
  size: file.size,
  read: () => file.text(),
});

/** From <input type="file"> (files or a folder via webkitdirectory). */
export function fromFileList(list: FileList | File[]): InputFile[] {
  return Array.from(list).map((f) => toInput(f, (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name));
}

/** From a drag-and-drop. Walks dropped folders; does not descend into dependency/build folders. */
export async function fromDataTransfer(dt: DataTransfer): Promise<{ inputs: InputFile[]; skippedDirs: string[] }> {
  const inputs: InputFile[] = [];
  const skippedDirs: string[] = [];
  const entries: FileSystemEntry[] = [];
  const looseFiles: File[] = [];
  for (const item of Array.from(dt.items)) {
    if (item.kind !== 'file') continue;
    const entry = item.webkitGetAsEntry?.();
    if (entry) entries.push(entry);
    else {
      const f = item.getAsFile();
      if (f) looseFiles.push(f);
    }
  }
  if (entries.length === 0 && looseFiles.length === 0) return { inputs: fromFileList(dt.files), skippedDirs };

  const readAll = (reader: FileSystemDirectoryReader) =>
    new Promise<FileSystemEntry[]>((resolve, reject) => {
      const all: FileSystemEntry[] = [];
      const next = () =>
        reader.readEntries((batch) => {
          if (batch.length === 0) resolve(all);
          else {
            all.push(...batch);
            next();
          }
        }, reject);
      next();
    });

  const walk = async (entry: FileSystemEntry): Promise<void> => {
    const path = entry.fullPath.replace(/^\//, '');
    if (entry.isFile) {
      const file = await new Promise<File | null>((res) => (entry as FileSystemFileEntry).file(res, () => res(null)));
      if (file) inputs.push(toInput(file, path));
      else inputs.push({ path: normalizePath(path), size: 1, read: () => Promise.reject(new Error('unreadable')) });
    } else if (entry.isDirectory) {
      if (SKIP_DIRS.test(entry.name)) {
        skippedDirs.push(path + '/');
        return;
      }
      try {
        const children = await readAll((entry as FileSystemDirectoryEntry).createReader());
        for (const c of children) await walk(c);
      } catch {
        skippedDirs.push(path + '/');
      }
    }
  };
  for (const e of entries) await walk(e);
  for (const f of looseFiles) inputs.push(toInput(f, f.name));
  return { inputs, skippedDirs };
}

/** If every path shares one top folder, use it as the project name and strip it. */
export function projectNameFor(inputs: InputFile[]): string {
  const tops = new Set(inputs.map((i) => (i.path.includes('/') ? i.path.split('/')[0] : '')));
  if (tops.size === 1) {
    const [top] = tops;
    if (top) return top;
  }
  return inputs.length === 1 ? inputs[0].path : 'Uploaded files';
}

export function stripRoot(inputs: InputFile[], root: string): InputFile[] {
  if (!root || !inputs.every((i) => i.path.startsWith(root + '/'))) return inputs;
  return inputs.map((i) => ({ ...i, path: i.path.slice(root.length + 1) }));
}

export function download(filename: string, text: string, type: string) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  }
}
