import type { Comparison, ComparisonEntry, Finding, ScanResult } from './types';

/**
 * Compare a baseline scan with a rescan.
 *   file (in order), so a changed-but-still-flagged line counts as still present.
 */
export function compareScans(baseline: ScanResult, rescan: ScanResult): Comparison {
  const rescannedPaths = new Set(rescan.scannedFiles.map((f) => f.path));
  const remaining = [...rescan.findings];
  const take = (pred: (f: Finding) => boolean): Finding | undefined => {
    const i = remaining.findIndex(pred);
    return i === -1 ? undefined : remaining.splice(i, 1)[0];
  };

  const entries: ComparisonEntry[] = [];
  const unmatched: Finding[] = [];
  for (const f of baseline.findings) {
    const exact = take((n) => n.fingerprint === f.fingerprint);
    if (exact) entries.push({ status: 'still-present', finding: f, current: exact });
    else unmatched.push(f);
  }
  for (const f of unmatched) {
    if (!rescannedPaths.has(f.file)) {
      entries.push({ status: 'file-not-rescanned', finding: f });
      continue;
    }
    const loose = take((n) => n.ruleId === f.ruleId && n.kind === f.kind && n.file === f.file);
    if (loose) entries.push({ status: 'still-present', finding: f, current: loose });
    else entries.push({ status: 'no-longer-detected', finding: f });
  }
  for (const n of remaining) entries.push({ status: 'new', finding: n });

  const counts = { 'no-longer-detected': 0, 'still-present': 0, new: 0, 'file-not-rescanned': 0 };
  for (const e of entries) counts[e.status]++;
  return { baselineId: baseline.id, rescanId: rescan.id, entries, counts };
}
