/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import {useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent} from 'react';
import {AlertTriangle, Cpu, FileCheck2, FolderKanban, LogOut, RefreshCw, ShieldCheck} from 'lucide-react';
import {AmbientBackdrop} from './components/AmbientBackdrop.tsx';
import {AuthGate} from './components/AuthGate.tsx';
import {CapabilitiesView} from './components/CapabilitiesView.tsx';
import {GatesView} from './components/GatesView.tsx';
import {OverviewView} from './components/OverviewView.tsx';
import {SourcesView} from './components/SourcesView.tsx';
import {ThemeToggle, type ThemeMode} from './components/ThemeToggle.tsx';
import {
  api,
  setAuthToken,
  setUnauthorizedHandler,
  type AuthStatusPayload,
  type CapabilitiesPayload,
  type ProjectDetail,
  type RegistryEntry,
} from './lib/api.ts';

type NavTab = 'overview' | 'sources' | 'gates' | 'capabilities';

const THEME_STORAGE_KEY = 'aca-siphon-theme';

const NAV_ITEMS: Array<{
  id: NavTab;
  label: string;
  shortLabel: string;
  icon: typeof FolderKanban;
}> = [
  {id: 'overview', label: 'Overview', shortLabel: 'Overview', icon: FolderKanban},
  {id: 'sources', label: 'Sources', shortLabel: 'Sources', icon: FileCheck2},
  {id: 'gates', label: 'Gates & Phases', shortLabel: 'Gates', icon: ShieldCheck},
  {id: 'capabilities', label: 'Capabilities', shortLabel: 'Runtime', icon: Cpu},
];

function readInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'dark' || saved === 'light') {
      return saved;
    }
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
  } catch {
    // Ignore storage access errors in restricted sandboxes.
  }
  return 'light';
}

export default function App() {
  const [tab, setTab] = useState<NavTab>('overview');
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [authStatus, setAuthStatus] = useState<AuthStatusPayload | null>(null);
  const [projects, setProjects] = useState<RegistryEntry[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [activeProject, setActiveProject] = useState<ProjectDetail | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilitiesPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Floating pill navigation measurement refs
  const navTrackRef = useRef<HTMLDivElement | null>(null);
  const navBtnRefs = useRef<Partial<Record<NavTab, HTMLButtonElement | null>>>({});
  const [pillStyle, setPillStyle] = useState<{x: number; width: number; ready: boolean}>({
    x: 0,
    width: 0,
    ready: false,
  });

  // Sync theme class on <html> and persist locally (UI preference only).
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors in restricted sandboxes.
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const updateSlidingPill = useCallback(() => {
    const track = navTrackRef.current;
    const activeBtn = navBtnRefs.current[tab];
    if (!track || !activeBtn) return;
    const trackRect = track.getBoundingClientRect();
    const btnRect = activeBtn.getBoundingClientRect();
    setPillStyle({
      x: btnRect.left - trackRect.left - track.clientLeft,
      width: btnRect.width,
      ready: true,
    });
  }, [tab]);

  useLayoutEffect(() => {
    if (!authStatus?.authenticated) return;
    updateSlidingPill();
    const raf = window.requestAnimationFrame(updateSlidingPill);
    return () => window.cancelAnimationFrame(raf);
  }, [authStatus?.authenticated, tab, updateSlidingPill]);

  useEffect(() => {
    if (!authStatus?.authenticated) return;
    const track = navTrackRef.current;
    const handleResize = () => updateSlidingPill();
    window.addEventListener('resize', handleResize);
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined' && track) {
      observer = new ResizeObserver(updateSlidingPill);
      observer.observe(track);
    }
    // Re-measure once fonts settle so pill aligns accurately with final glyph widths.
    if (document.fonts?.ready) {
      void document.fonts.ready.then(updateSlidingPill);
    }
    return () => {
      window.removeEventListener('resize', handleResize);
      observer?.disconnect();
    };
  }, [authStatus?.authenticated, updateSlidingPill]);

  const handleNavKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = NAV_ITEMS.findIndex((item) => item.id === tab);
    if (idx < 0) return;
    let nextIdx = -1;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % NAV_ITEMS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + NAV_ITEMS.length) % NAV_ITEMS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = NAV_ITEMS.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      const target = NAV_ITEMS[nextIdx].id;
      setTab(target);
      navBtnRefs.current[target]?.focus();
    }
  };

  const clearProtectedState = useCallback(() => {
    setProjects([]);
    setSelectedId(null);
    setActiveProject(null);
    setCapabilities(null);
    setLoadError(null);
  }, []);

  const loadProjects = useCallback(async (preferId?: string | null) => {
    const res = await api.listProjects();
    setProjects(res.projects);
    const targetId =
      preferId && res.projects.some((p) => p.id === preferId)
        ? preferId
        : res.projects[0]?.id ?? null;
    setSelectedId(targetId);
    if (targetId) {
      const detail = await api.getProject(targetId);
      setActiveProject(detail);
    } else {
      setActiveProject(null);
    }
  }, []);

  const loadWorkspaceData = useCallback(async () => {
    setLoadError(null);
    const [projRes, capRes] = await Promise.all([api.listProjects(), api.getCapabilities()]);
    setProjects(projRes.projects);
    setCapabilities(capRes);
    const firstId = projRes.projects[0]?.id ?? null;
    setSelectedId(firstId);
    if (firstId) {
      const detail = await api.getProject(firstId);
      setActiveProject(detail);
    } else {
      setActiveProject(null);
    }
  }, []);

  const checkAuthAndLoad = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
      if (status.authenticated) {
        await loadWorkspaceData();
      }
    } catch (err) {
      setAuthStatus(null);
      clearProtectedState();
      setLoadError(err instanceof Error ? err.message : 'Unable to reach local loopback server.');
    } finally {
      setLoading(false);
    }
  }, [clearProtectedState, loadWorkspaceData]);

  const refreshActiveProject = useCallback(async () => {
    if (!selectedId) return;
    const [listRes, detail] = await Promise.all([
      api.listProjects(),
      api.getProject(selectedId),
    ]);
    setProjects(listRes.projects);
    setActiveProject(detail);
  }, [selectedId]);

  const refreshCapabilities = useCallback(async () => {
    const res = await api.getCapabilities();
    setCapabilities(res);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearProtectedState();
      setAuthStatus((prev) =>
        prev
          ? {...prev, authenticated: false, actor: null, expiresAt: null}
          : {
              configured: true,
              source: 'claimed',
              authenticated: false,
              actor: null,
              expiresAt: null,
              bootstrapRequired: false,
            }
      );
    });
    return () => {
      setUnauthorizedHandler(null);
    };
  }, [clearProtectedState]);

  useEffect(() => {
    void checkAuthAndLoad();
  }, [checkAuthAndLoad]);

  async function handleAuthenticated(
    token: string,
    actor: 'OWNER',
    expiresAt: string,
    source: 'env' | 'claimed'
  ) {
    setAuthToken(token);
    setAuthStatus({
      configured: true,
      source,
      authenticated: true,
      actor,
      expiresAt,
      bootstrapRequired: false,
    });
    setLoading(true);
    try {
      await loadWorkspaceData();
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load workspace data.');
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    try {
      await api.logoutOwner();
    } catch {
      // Clear local session regardless of network error.
    }
    setAuthToken(null);
    clearProtectedState();
    setAuthStatus((prev) =>
      prev
        ? {...prev, authenticated: false, actor: null, expiresAt: null}
        : {
            configured: true,
            source: 'claimed',
            authenticated: false,
            actor: null,
            expiresAt: null,
            bootstrapRequired: false,
          }
    );
  }

  async function handleSelectProject(id: string) {
    setSelectedId(id);
    setLoadError(null);
    try {
      const detail = await api.getProject(id);
      setActiveProject(detail);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load project.');
    }
  }

  async function handleProjectCreated(id: string) {
    await loadProjects(id);
  }

  // Initial loading state: never display authenticated shell prematurely (SEC-B-16).
  if (loading && !authStatus) {
    return (
      <div className="relative min-h-screen flex items-center justify-center p-6">
        <AmbientBackdrop />
        <div className="relative z-10 text-sm text-[var(--siphon-ink-muted)] font-mono">
          Checking session status...
        </div>
      </div>
    );
  }

  // Fail-closed Server Unavailable / Retry screen when /api/auth/status fails (SEC-B-16 / CHG-013).
  if (!authStatus) {
    return (
      <div className="relative min-h-screen flex items-center justify-center p-6">
        <AmbientBackdrop />
        <div className="fixed top-4 right-4 z-20">
          <ThemeToggle theme={theme} onToggle={toggleTheme} />
        </div>
        <div className="relative z-10 w-full max-w-md siphon-card p-8 space-y-5 siphon-page-enter">
          <div className="inline-flex items-center gap-2 text-xs font-mono text-[var(--siphon-warn-ink)]">
            <AlertTriangle className="w-4 h-4" />
            <span>Fail-closed · Server unavailable</span>
          </div>
          <h1 className="siphon-display text-3xl leading-tight text-[var(--siphon-ink)]">
            Cannot verify session status
          </h1>
          <p className="text-sm leading-relaxed text-[var(--siphon-ink-muted)]">
            {loadError ?? 'The local Control Plane server did not respond. Protected views stay locked until authentication status is verified.'}
          </p>
          <button
            type="button"
            onClick={() => void checkAuthAndLoad()}
            className="siphon-btn-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-4 h-4" />
            Retry connection
          </button>
        </div>
      </div>
    );
  }

  // Unauthenticated or corrupt store gate: never render navigation shell unless authenticated === true.
  if (!authStatus.authenticated) {
    return (
      <AuthGate
        status={authStatus}
        onAuthenticated={handleAuthenticated}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    );
  }

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === tab)?.label ?? 'Overview';

  return (
    <div className="relative min-h-screen flex flex-col">
      <AmbientBackdrop />

      {/* SIPHON Floating Glassmorphism Navigation Chrome */}
      <header className="sticky top-0 z-30 px-4 sm:px-6 pt-3.5 sm:pt-5 pb-2 pointer-events-none">
        <div className="max-w-6xl mx-auto flex flex-col md:flex-row md:items-center md:justify-between gap-3 pointer-events-auto">
          {/* Row 1 on mobile / Left & Right zones on desktop */}
          <div className="flex items-center justify-between md:contents">
            {/* Zone 1: Wordmark */}
            <button
              type="button"
              onClick={() => setTab('overview')}
              className="siphon-display text-2xl sm:text-[1.7rem] leading-none text-[var(--siphon-ink)] hover:opacity-80 transition-opacity whitespace-nowrap shrink-0 cursor-pointer md:order-1"
            >
              ACA Control Plane
            </button>

            {/* Zone 3: Theme Toggle + Lock */}
            <div className="flex items-center gap-2 shrink-0 md:order-3">
              <ThemeToggle theme={theme} onToggle={toggleTheme} />
              <button
                type="button"
                onClick={handleLogout}
                className="siphon-glass-nav inline-flex items-center gap-1.5 h-9 px-3.5 rounded-full text-xs font-medium text-[var(--siphon-ink)] hover:bg-[var(--siphon-surface-hover)] whitespace-nowrap shrink-0 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Lock</span>
              </button>
            </div>
          </div>

          {/* Zone 2: Floating Glass Pill Navigation with Animated Sliding Active Pill */}
          <nav
            aria-label="Workspace navigation"
            className="flex justify-center md:order-2 min-w-0"
          >
            <div
              ref={navTrackRef}
              onKeyDown={handleNavKeyDown}
              className="siphon-glass-nav relative inline-flex items-center p-1 rounded-full max-w-full"
            >
              {/* Animated sliding active pill (compositor-only transform) */}
              <span
                aria-hidden="true"
                className="pointer-events-none absolute top-1 bottom-1 left-0 rounded-full bg-[var(--siphon-pill-bg)] shadow-sm transition-[transform,width,opacity] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)]"
                style={{
                  transform: `translate3d(${pillStyle.x}px, 0, 0)`,
                  width: `${pillStyle.width}px`,
                  opacity: pillStyle.ready ? 1 : 0,
                }}
              />

              {NAV_ITEMS.map(({id, label, shortLabel, icon: Icon}) => {
                const active = tab === id;
                return (
                  <button
                    key={id}
                    ref={(el) => {
                      navBtnRefs.current[id] = el;
                    }}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    aria-label={label}
                    title={label}
                    onClick={() => setTab(id)}
                    className={`relative z-10 inline-flex items-center justify-center gap-1.5 px-3 sm:px-4 h-8 sm:h-9 rounded-full text-xs sm:text-[13px] font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors duration-200 ${
                      active
                        ? 'text-[var(--siphon-pill-ink)]'
                        : 'text-[var(--siphon-nav-inactive)] hover:text-[var(--siphon-nav-hover)]'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0 hidden sm:inline-block" />
                    <span className="sm:hidden">{shortLabel}</span>
                    <span className="hidden sm:inline">{label}</span>
                  </button>
                );
              })}
            </div>
          </nav>
        </div>
      </header>

      {/* Main Content Canvas */}
      <main className="relative z-10 flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 pt-5 sm:pt-8 pb-10">
        {/* Quiet unboxed context bar (preserves breadcrumb, phase & source counts) */}
        <div className="mb-6 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--siphon-ink-muted)] border-b border-[var(--siphon-divider)] pb-3">
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-mono whitespace-nowrap">SMP v1.0.0</span>
            <span aria-hidden="true">/</span>
            <span className="text-[var(--siphon-ink)] font-medium truncate">
              {activeProject ? `${activeProject.manifest.name} · ${activeNavLabel}` : activeNavLabel}
            </span>
          </div>
          {activeProject && (
            <div className="flex items-center gap-2.5 font-mono tabular-nums whitespace-nowrap shrink-0">
              <span>Phase {activeProject.manifest.phase}</span>
              <span aria-hidden="true">·</span>
              <span>
                {activeProject.sources.length} {activeProject.sources.length === 1 ? 'source' : 'sources'}
              </span>
            </div>
          )}
        </div>

        {loadError && (
          <div
            role="alert"
            className="mb-6 siphon-alert-error px-4 py-3 text-sm"
          >
            {loadError}
          </div>
        )}

        {loading ? (
          <div className="space-y-4">
            <div className="h-10 w-64 rounded-lg bg-[var(--siphon-surface-subtle)]" />
            <div className="h-4 w-96 max-w-full rounded bg-[var(--siphon-surface-subtle)]" />
            <div className="h-44 siphon-card" />
          </div>
        ) : (
          <div key={tab} className="siphon-page-enter">
            {tab === 'overview' && (
              <OverviewView
                projects={projects}
                activeProject={activeProject}
                onSelectProject={handleSelectProject}
                onProjectCreated={handleProjectCreated}
                onRefreshProject={refreshActiveProject}
                onNavigate={(next) => setTab(next)}
              />
            )}
            {tab === 'sources' && (
              <SourcesView project={activeProject} onRefresh={refreshActiveProject} />
            )}
            {tab === 'gates' && (
              <GatesView project={activeProject} onRefresh={refreshActiveProject} />
            )}
            {tab === 'capabilities' && (
              <CapabilitiesView capabilities={capabilities} onRefresh={refreshCapabilities} />
            )}
          </div>
        )}
      </main>

      {/* Minimal quiet footer preserving existing operating-mode info */}
      <footer className="relative z-10 w-full max-w-6xl mx-auto px-4 sm:px-6 pb-8 pt-2">
        <div className="border-t border-[var(--siphon-divider)] pt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--siphon-ink-subtle)]">
          <span>Loopback only · Offline core · Verified Owner session</span>
          <span className="font-mono">ACA Control Plane · SMP v1.0.0</span>
        </div>
      </footer>
    </div>
  );
}
