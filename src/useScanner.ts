import { useCallback, useState } from 'react';
import { intake, type InputFile } from './scanner/files';
import { scan } from './scanner/engine';
import type { ScanResult, SkippedFile } from './scanner/types';
import { projectNameFor, stripRoot } from './upload';

export interface Progress {
  phase: 'reading' | 'analyzing';
  done: number;
  total: number;
  currentFile?: string;
}

export function useScanner() {
  const [progress, setProgress] = useState<Progress | null>(null);

  const run = useCallback(async (inputs: InputFile[], label: string, extraSkipped: SkippedFile[] = []): Promise<ScanResult> => {
    const projectName = projectNameFor(inputs);
    const files = stripRoot(inputs, projectName);
    setProgress({ phase: 'reading', done: 0, total: files.length });
    try {
      const { files: sources, skipped } = await intake(files, (done, total) => setProgress({ phase: 'reading', done, total }));
      const result = await scan(sources, {
        label,
        projectName,
        skipped: [...extraSkipped, ...skipped],
        onProgress: (p) => setProgress({ phase: 'analyzing', done: p.done, total: p.total, currentFile: p.currentFile }),
      });
      return result;
    } finally {
      setProgress(null);
    }
  }, []);

  return { progress, run };
}
