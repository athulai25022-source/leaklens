import { useEffect, useRef, type ReactNode } from 'react';
import { BadgeCheck, Box, Bug, FileText, LayoutDashboard, Lock, Menu, Radar, ScanEye, X } from 'lucide-react';
import { cx } from './ui';

export type View = 'overview' | 'findings' | 'finding' | 'verify' | 'reports';

interface NavItem {
  view: View;
  label: string;
  icon: ReactNode;
  badge?: number;
  disabled?: boolean;
}

interface LayoutProps {
  view: View;
  onNavigate: (v: View) => void;
  findingsCount: number | null;
  projectName: string | null;
  status: string | null;
  scanning: boolean;
  onNewScan: () => void;
  sidebarOpen: boolean;
  setSidebarOpen: (open: boolean) => void;
  children: ReactNode;
}

export function Layout(p: LayoutProps) {
  const hasScan = p.findingsCount !== null;
  const items: NavItem[] = [
    { view: 'overview', label: 'Overview', icon: <LayoutDashboard size={18} /> },
    { view: 'findings', label: 'Findings', icon: <Bug size={18} />, badge: p.findingsCount ?? undefined, disabled: !hasScan },
    { view: 'verify', label: 'Fix Verification', icon: <BadgeCheck size={18} />, disabled: !hasScan },
    { view: 'reports', label: 'Reports', icon: <FileText size={18} />, disabled: !hasScan },
  ];
  const closeRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLButtonElement>(null);
  const wasOpen = useRef(false);

  useEffect(() => {
    if (!p.sidebarOpen) {
      // return focus to the menu button when the mobile drawer closes
      if (wasOpen.current && window.matchMedia('(max-width: 1023px)').matches) menuRef.current?.focus();
      wasOpen.current = false;
      return;
    }
    wasOpen.current = true;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && p.setSidebarOpen(false);
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [p.sidebarOpen]); // eslint-disable-line react-hooks/exhaustive-deps

  const current = p.view === 'finding' ? 'findings' : p.view;

  return (
    <div className="min-h-screen flex flex-col lg:flex-row">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 bg-primary text-on-primary px-gutter-md py-gutter-sm rounded-sm font-label text-label-lg">
        Skip to content
      </a>
      {p.sidebarOpen && <div onClick={() => p.setSidebarOpen(false)} className="fixed inset-0 bg-background/80 z-30 lg:hidden" aria-hidden="true" />}

      <aside
        id="app-sidebar"
        className={cx(
          'fixed inset-y-0 left-0 z-40 w-60 bg-surface border-r border-outline-variant flex flex-col justify-between lg:min-h-screen transform lg:translate-x-0 lg:static transition-transform duration-surface-enter',
          p.sidebarOpen ? 'translate-x-0' : '-translate-x-full',
        )}
        aria-label="Sidebar"
      >
        <div className="flex flex-col">
          <div className="h-14 px-gutter-md flex items-center justify-between border-b border-outline-variant">
            <button type="button" onClick={() => p.onNavigate('overview')} className="flex items-center gap-gutter-sm text-on-surface">
              <span className="w-7 h-7 rounded-xs bg-primary-container border border-primary/40 flex items-center justify-center text-primary">
                <ScanEye size={16} aria-hidden="true" />
              </span>
              <span className="font-headline text-title-md tracking-wide uppercase">LeakLens</span>
            </button>
            <button ref={closeRef} type="button" onClick={() => p.setSidebarOpen(false)} aria-label="Close navigation" className="lg:hidden text-on-surface-variant hover:text-on-surface p-gutter-xs">
              <X size={20} aria-hidden="true" />
            </button>
          </div>
          <nav aria-label="Main navigation" className="p-gutter-sm flex flex-col gap-gutter-xs">
            {items.map((it) => {
              const active = current === it.view;
              return (
                <button
                  key={it.view}
                  type="button"
                  disabled={it.disabled}
                  aria-current={active ? 'page' : undefined}
                  title={it.disabled ? 'Run a scan first' : undefined}
                  onClick={() => p.onNavigate(it.view)}
                  className={cx(
                    'flex items-center justify-between gap-gutter-sm px-gutter-sm py-gutter-sm rounded-sm font-label text-label-lg text-left border transition-colors duration-state-change',
                    active
                      ? 'bg-surface-container-high text-on-surface border-outline-variant'
                      : 'border-transparent text-on-surface-variant hover:text-on-surface hover:bg-surface-container disabled:opacity-40 disabled:hover:bg-transparent disabled:hover:text-on-surface-variant disabled:cursor-not-allowed',
                  )}
                >
                  <span className="flex items-center gap-gutter-sm">
                    <span className={cx(active && 'text-primary')} aria-hidden="true">{it.icon}</span>
                    <span>{it.label}</span>
                  </span>
                  {it.badge !== undefined && (
                    <span className="px-gutter-xs py-0.5 rounded-xs bg-surface-container-highest text-on-surface font-mono text-mono-sm tabular-nums" aria-label={`${it.badge} possible issues`}>
                      {it.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
        <div className="p-gutter-sm border-t border-outline-variant">
          <div className="flex items-start gap-gutter-sm px-gutter-sm py-gutter-sm rounded-sm bg-surface-container border border-outline-variant">
            <Lock size={16} className="text-primary shrink-0 mt-0.5" aria-hidden="true" />
            <div className="flex flex-col gap-0.5">
              <span className="font-label text-label-lg text-on-surface">Runs locally</span>
              <span className="font-body text-body-sm text-on-surface-variant">Your code never leaves this device and is never executed.</span>
            </div>
          </div>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 bg-surface border-b border-outline-variant px-gutter-md lg:px-gutter-lg flex items-center justify-between gap-gutter-md sticky top-0 z-20">
          <div className="flex items-center gap-gutter-sm min-w-0">
            <button
              ref={menuRef}
              type="button"
              onClick={() => p.setSidebarOpen(true)}
              aria-label="Open navigation"
              aria-expanded={p.sidebarOpen}
              aria-controls="app-sidebar"
              className="lg:hidden shrink-0 inline-flex items-center justify-center w-9 h-9 rounded-sm bg-surface-container border border-outline-variant text-on-surface"
            >
              <Menu size={20} aria-hidden="true" />
            </button>
            {p.projectName && (
              <div className="flex items-center gap-gutter-sm min-w-0 bg-surface-container border border-outline-variant rounded-sm px-gutter-sm py-gutter-xs">
                <Box size={16} className="text-on-surface-variant shrink-0" aria-hidden="true" />
                <span className="font-mono text-mono-sm text-on-surface truncate">{p.projectName}</span>
              </div>
            )}
            {p.status && (
              <div className="hidden md:flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-sm bg-surface-container-low border border-outline-variant shrink-0">
                <span className={cx('w-2 h-2 rounded-full', p.scanning ? 'bg-medium animate-pulse' : 'bg-primary')} aria-hidden="true" />
                <span className="font-mono text-mono-sm text-on-surface-variant tabular-nums">{p.status}</span>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={p.onNewScan}
            disabled={p.scanning}
            className="shrink-0 inline-flex items-center justify-center gap-gutter-sm px-gutter-sm sm:px-gutter-md py-gutter-sm rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change whitespace-nowrap disabled:opacity-50"
          >
            <Radar size={16} aria-hidden="true" />
            <span>New Scan</span>
          </button>
        </header>
        <main id="main" tabIndex={-1} className="flex-1 p-gutter-md lg:p-gutter-lg max-w-7xl w-full mx-auto flex flex-col gap-gutter-lg outline-none">
          {p.children}
        </main>
      </div>
    </div>
  );
}
