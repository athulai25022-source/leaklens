import { useCallback, useState } from 'react';
import { Layout, type View } from './components/Layout';
import { compareScans } from './scanner/compare';
import type { InputFile } from './scanner/files';
import { toJson, toText } from './scanner/report';
import type { Comparison, Finding, ScanResult, SkippedFile } from './scanner/types';
import { download, fromDataTransfer, fromFileList } from './upload';
import { useScanner } from './useScanner';
import { FindingDetail } from './views/FindingDetail';
import { Findings } from './views/Findings';
import { Overview } from './views/Overview';
import { Reports } from './views/Reports';
import { Verify } from './views/Verify';

type Target = 'baseline' | 'rescan';

export default function App() {
  const [view, setView] = useState<View>('overview');
  const [baseline, setBaseline] = useState<ScanResult | null>(null);
  const [rescan, setRescan] = useState<ScanResult | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [showUpload, setShowUpload] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [target, setTarget] = useState<Target>('baseline');
  const { progress, run } = useScanner();

  const navigate = useCallback((v: View) => {
    setView(v);
    setSidebarOpen(false);
    window.scrollTo({ top: 0 });
    requestAnimationFrame(() => document.getElementById('main')?.focus({ preventScroll: true }));
  }, []);

  const runScan = async (inputs: InputFile[], skippedDirs: string[], t: Target) => {
    setError(null);
    if (inputs.length === 0 && skippedDirs.length === 0) {
      setError('No files were selected. Choose a project folder or some source files.');
      return;
    }
    setTarget(t);
    const extra: SkippedFile[] = skippedDirs.map((path) => ({ path, reason: 'excluded-folder' }));
    try {
      const n = t === 'baseline' ? 1 : 2;
      const result = await run(inputs, t === 'baseline' ? 'Original scan' : `Rescan ${n}`, extra);
      if (t === 'baseline') {
        setBaseline(result);
        setRescan(null);
        setComparison(null);
        setShowUpload(false);
        setSelected(null);
        navigate('overview');
      } else if (baseline) {
        setRescan(result);
        setComparison(compareScans(baseline, result));
      }
    } catch (e) {
      setError(`The scan could not be completed: ${e instanceof Error ? e.message : String(e)}. Try uploading fewer files.`);
    }
  };

  const onFiles = (t: Target) => (list: FileList) => runScan(fromFileList(list), [], t);
  const onDrop = (t: Target) => async (dt: DataTransfer) => {
    try {
      const { inputs, skippedDirs } = await fromDataTransfer(dt);
      await runScan(inputs, skippedDirs, t);
    } catch (e) {
      setError(`Could not read the dropped items: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const exportReport = (format: 'txt' | 'json') => {
    if (!baseline) return;
    const stamp = baseline.finishedAt.slice(0, 19).replace(/[:T]/g, '-');
    const name = `leaklens-report-${baseline.projectName.replace(/[^\w.-]+/g, '_')}-${stamp}`;
    if (format === 'json') download(`${name}.json`, toJson(baseline, comparison), 'application/json');
    else download(`${name}.txt`, toText(baseline, comparison), 'text/plain');
  };

  const open = (f: Finding) => {
    setSelected(f);
    navigate('finding');
  };

  const status = progress
    ? `${progress.phase === 'reading' ? 'Reading' : 'Scanning'} ${progress.done}/${progress.total}`
    : baseline
      ? `${baseline.label} · ${baseline.scannedFiles.length} files · ${baseline.findings.length} possible issues`
      : null;

  let content;
  if (view === 'finding' && selected) {
    content = <FindingDetail finding={selected} onBack={() => navigate('findings')} onVerify={() => navigate('verify')} />;
  } else if (view === 'findings' && baseline) {
    content = <Findings scan={baseline} onOpen={open} />;
  } else if (view === 'verify' && baseline) {
    content = (
      <Verify
        baseline={baseline}
        rescan={rescan}
        comparison={comparison}
        progress={target === 'rescan' ? progress : null}
        error={error}
        onDismissError={() => setError(null)}
        onFiles={onFiles('rescan')}
        onDrop={onDrop('rescan')}
        onOpen={open}
        onAdopt={() => {
          if (!rescan) return;
          setBaseline({ ...rescan, label: 'Current scan (from rescan)' });
          setRescan(null);
          setComparison(null);
          navigate('overview');
        }}
        onClear={() => {
          setRescan(null);
          setComparison(null);
        }}
      />
    );
  } else if (view === 'reports' && baseline) {
    content = <Reports scan={baseline} comparison={comparison} onExport={exportReport} />;
  } else {
    content = (
      <Overview
        scan={baseline}
        progress={target === 'baseline' ? progress : null}
        error={error}
        showUpload={showUpload}
        onCancelUpload={() => setShowUpload(false)}
        onDismissError={() => setError(null)}
        onFiles={onFiles('baseline')}
        onDrop={onDrop('baseline')}
        onOpen={open}
        onViewAll={() => navigate('findings')}
        onExport={exportReport}
        onReports={() => navigate('reports')}
      />
    );
  }

  return (
    <Layout
      view={view}
      onNavigate={navigate}
      findingsCount={baseline ? baseline.findings.length : null}
      projectName={baseline?.projectName ?? null}
      status={status}
      scanning={!!progress}
      onNewScan={() => {
        setShowUpload(true);
        setError(null);
        navigate('overview');
      }}
      sidebarOpen={sidebarOpen}
      setSidebarOpen={setSidebarOpen}
    >
      {content}
    </Layout>
  );
}
