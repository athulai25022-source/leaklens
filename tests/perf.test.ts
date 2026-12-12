import { describe, expect, it } from 'vitest';
import { scan } from '../src/scanner/engine';
import type { SourceFile } from '../src/scanner/types';

describe('performance', () => {
  it('scans 3000 medium-sized files (~45 MB of code) in reasonable time, with project-wide checks done once', async () => {
    const body = Array.from({ length: 120 }, (_, i) => `export function fn${i}(a: number, b: string) {\n  const x = a * ${i};\n  if (b.length > ${i}) return \`value \${b} \${x}\`;\n  return [x, b].join('-');\n}`).join('\n');
    const files: SourceFile[] = Array.from({ length: 3000 }, (_, i) => ({
      path: `src/mod${Math.floor(i / 100)}/file${i}.ts`,
      kind: 'js',
      content: body + (i === 1234 ? "\nrouter.post('/login', h);\nrouter.get('/admin/users', list);\n" : ''),
    }));
    const t0 = performance.now();
    const r = await scan(files);
    const ms = performance.now() - t0;
    console.log(`perf: ${files.length} files in ${ms.toFixed(0)} ms`);
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(['LL-AUTHZ-007', 'LL-RATE-002']);
    expect(ms).toBeLessThan(30000);
  }, 60000);
});
