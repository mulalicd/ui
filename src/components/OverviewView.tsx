import {useState, type FormEvent} from 'react';
import {Download, FolderPlus} from 'lucide-react';
import {
  TARGET_LABELS,
  api,
  formatBytes,
  formatDateTime,
  type ExportArchiveResult,
  type ProjectDetail,
  type RegistryEntry,
  type TargetClassification,
} from '../lib/api.ts';

interface OverviewViewProps {
  projects: RegistryEntry[];
  activeProject: ProjectDetail | null;
  onSelectProject: (id: string) => void;
  onProjectCreated: (id: string) => void;
  onRefreshProject: () => Promise<void>;
  onNavigate: (tab: 'sources' | 'gates' | 'capabilities') => void;
}

export function OverviewView({
  projects,
  activeProject,
  onSelectProject,
  onProjectCreated,
  onRefreshProject,
  onNavigate,
}: OverviewViewProps) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [target, setTarget] = useState<TargetClassification>('local_standalone');
  const [creating, setCreating] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState<ExportArchiveResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setCreating(true);
    try {
      const created = await api.createProject({name, description, targetClassification: target});
      setName('');
      setDescription('');
      onProjectCreated(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setCreating(false);
    }
  }

  async function handleExport() {
    if (!activeProject) return;
    setError(null);
    setExporting(true);
    try {
      const result = await api.exportArchive(activeProject.manifest.id);
      setLastExport(result);
      await onRefreshProject();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setExporting(false);
    }
  }

  async function handleDownload(filename: string) {
    if (!activeProject) return;
    setError(null);
    try {
      await api.downloadExport(activeProject.manifest.id, filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    }
  }

  return (
    <div className="space-y-8">
      <div className="space-y-2.5">
        <h1 className="siphon-display text-[2.25rem] sm:text-[2.75rem] leading-[1.06] text-[var(--siphon-ink)]">
          Workspace overview
        </h1>
        <p className="text-sm sm:text-[15px] leading-relaxed text-[var(--siphon-ink-muted)] max-w-2xl">
          Local-first governance console for reference intake, source integrity, owner approval gates, and raw CDP capability verification. All records reside under{' '}
          <span className="font-mono text-[var(--siphon-ink)]">smp-workspace/</span> with zero cloud persistence and zero metered AI calls.
        </p>
      </div>

      {error && (
        <div role="alert" className="siphon-alert-error px-4 py-3 text-sm">
          {error}
        </div>
      )}

      {/* Active project summary band */}
      {activeProject ? (
        <section className="siphon-card p-6 sm:p-7">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--siphon-divider)] pb-5">
            <div className="space-y-1.5 min-w-0">
              <div className="text-xs text-[var(--siphon-ink-muted)] flex flex-wrap items-center gap-2">
                <span className="font-mono">{activeProject.manifest.id}</span>
                <span aria-hidden="true">·</span>
                <span>{TARGET_LABELS[activeProject.manifest.targetClassification]}</span>
                <span aria-hidden="true">·</span>
                <span>Updated {formatDateTime(activeProject.manifest.updatedAt)}</span>
              </div>
              <h2 className="siphon-display text-2xl sm:text-[1.85rem] leading-tight text-[var(--siphon-ink)] truncate">
                {activeProject.manifest.name}
              </h2>
              {activeProject.manifest.description && (
                <p className="text-sm leading-relaxed text-[var(--siphon-ink-muted)] max-w-2xl">
                  {activeProject.manifest.description}
                </p>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleExport}
                disabled={exporting}
                className="siphon-btn-primary inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                {exporting ? 'Exporting...' : 'Export archive'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-6 pt-5">
            <div>
              <div className="text-xs text-[var(--siphon-ink-muted)]">Current phase</div>
              <div className="mt-1.5 text-2xl font-medium text-[var(--siphon-ink)] font-mono tabular-nums">
                {activeProject.manifest.phase}
              </div>
              <button
                type="button"
                onClick={() => onNavigate('gates')}
                className="mt-1 text-xs text-[var(--siphon-ink-secondary)] underline underline-offset-4 hover:text-[var(--siphon-ink)] cursor-pointer transition-colors"
              >
                Manage gates
              </button>
            </div>
            <div>
              <div className="text-xs text-[var(--siphon-ink-muted)]">Registered sources</div>
              <div className="mt-1.5 text-2xl font-medium text-[var(--siphon-ink)] font-mono tabular-nums">
                {activeProject.sources.length}
              </div>
              <button
                type="button"
                onClick={() => onNavigate('sources')}
                className="mt-1 text-xs text-[var(--siphon-ink-secondary)] underline underline-offset-4 hover:text-[var(--siphon-ink)] cursor-pointer transition-colors"
              >
                Open source intake
              </button>
            </div>
            <div>
              <div className="text-xs text-[var(--siphon-ink-muted)]">Active spec version</div>
              <div className="mt-1.5 text-2xl font-medium text-[var(--siphon-ink)] font-mono tabular-nums">
                {activeProject.manifest.activeSpecVersion > 0
                  ? `v${activeProject.manifest.activeSpecVersion}`
                  : 'None'}
              </div>
              <div className="mt-1 text-xs font-mono text-[var(--siphon-ink-subtle)] truncate">
                {activeProject.manifest.activeSpecSha256
                  ? activeProject.manifest.activeSpecSha256.slice(0, 12)
                  : 'Draft pending'}
              </div>
            </div>
            <div>
              <div className="text-xs text-[var(--siphon-ink-muted)]">Active stop conditions</div>
              <div
                className={`mt-1.5 text-2xl font-medium font-mono tabular-nums ${
                  activeProject.activeStops.length > 0
                    ? 'text-[var(--siphon-err-ink)]'
                    : 'text-[var(--siphon-ink)]'
                }`}
              >
                {activeProject.activeStops.length}
              </div>
              <div className="mt-1 text-xs text-[var(--siphon-ink-subtle)]">
                {activeProject.activeStops.length > 0 ? 'Transitions locked' : 'Clear'}
              </div>
            </div>
          </div>

          {lastExport && (
            <div className="mt-5 pt-4 border-t border-[var(--siphon-divider)] text-xs text-[var(--siphon-ink-secondary)] flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono break-all">
                Exported {lastExport.archiveFilename} · {formatBytes(lastExport.archiveBytes)} ·{' '}
                {lastExport.fileCount} files · sha256 {lastExport.archiveSha256.slice(0, 16)}
              </div>
              <div className="flex items-center gap-4 shrink-0">
                <button
                  type="button"
                  onClick={() => handleDownload(lastExport.archiveFilename)}
                  className="underline underline-offset-4 text-[var(--siphon-ink)] font-medium cursor-pointer"
                >
                  Download .tar.gz
                </button>
                <button
                  type="button"
                  onClick={() => handleDownload(lastExport.checksumFilename)}
                  className="underline underline-offset-4 text-[var(--siphon-ink-secondary)] hover:text-[var(--siphon-ink)] cursor-pointer"
                >
                  Download SHA256SUMS.txt
                </button>
              </div>
            </div>
          )}

          {activeProject.exports.length > 0 && !lastExport && (
            <div className="mt-5 pt-4 border-t border-[var(--siphon-divider)]">
              <div className="text-xs text-[var(--siphon-ink-muted)] mb-2">Previous local exports</div>
              <div className="flex flex-wrap gap-x-5 gap-y-1.5 text-xs font-mono">
                {activeProject.exports.slice(0, 4).map((file) => (
                  <button
                    key={file}
                    type="button"
                    onClick={() => handleDownload(file)}
                    className="text-[var(--siphon-ink-secondary)] underline underline-offset-4 hover:text-[var(--siphon-ink)] cursor-pointer"
                  >
                    {file}
                  </button>
                ))}
              </div>
            </div>
          )}
        </section>
      ) : (
        <section className="siphon-card p-6 sm:p-7">
          <p className="text-sm text-[var(--siphon-ink-muted)]">
            No project is selected yet. Create a local workspace project below to begin source intake and phase governance.
          </p>
        </section>
      )}

      {/* Split grid: Create project + Project registry */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-5 siphon-card p-6 sm:p-7">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)] mb-1">
            Create project
          </h2>
          <p className="text-xs leading-relaxed text-[var(--siphon-ink-muted)] mb-5">
            Initializes an isolated directory tree under <span className="font-mono text-[var(--siphon-ink-secondary)]">smp-workspace/projects/</span> in Phase P0.
          </p>
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label
                htmlFor="proj-name"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Project name
              </label>
              <input
                id="proj-name"
                type="text"
                required
                minLength={2}
                maxLength={100}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Checkout Flow Reference"
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label
                htmlFor="proj-target"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Target classification (SMP-001.6)
              </label>
              <select
                id="proj-target"
                value={target}
                onChange={(e) => setTarget(e.target.value as TargetClassification)}
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              >
                {Object.entries(TARGET_LABELS).map(([key, label]) => (
                  <option key={key} value={key}>
                    {label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="proj-desc"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Scope note (optional)
              </label>
              <textarea
                id="proj-desc"
                rows={2}
                maxLength={500}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Short summary of reference material and intended boundary."
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>

            <button
              type="submit"
              disabled={creating}
              className="siphon-btn-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              <FolderPlus className="w-4 h-4" />
              {creating ? 'Creating...' : 'Create project'}
            </button>
          </form>
        </section>

        <section className="lg:col-span-7 siphon-card overflow-hidden">
          <div className="px-6 py-4 border-b border-[var(--siphon-divider)] flex items-center justify-between gap-2">
            <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
              Local project registry
            </h2>
            <span className="text-xs text-[var(--siphon-ink-muted)] font-mono tabular-nums whitespace-nowrap">
              {projects.length} {projects.length === 1 ? 'project' : 'projects'}
            </span>
          </div>
          {projects.length === 0 ? (
            <div className="px-6 py-12 text-sm text-[var(--siphon-ink-muted)] text-center">
              No projects registered yet. Create your first workspace project on the left.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="siphon-table-head text-xs font-medium">
                    <th className="py-2.5 px-6">Project</th>
                    <th className="py-2.5 px-4">Target</th>
                    <th className="py-2.5 px-4">Phase</th>
                    <th className="py-2.5 px-6 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="text-sm">
                  {projects.map((p) => {
                    const isSelected = activeProject?.manifest.id === p.id;
                    return (
                      <tr
                        key={p.id}
                        className={`siphon-table-row ${
                          isSelected ? 'bg-[var(--siphon-surface-subtle)]' : ''
                        }`}
                      >
                        <td className="py-3.5 px-6">
                          <div className="font-medium text-[var(--siphon-ink)]">{p.name}</div>
                          <div className="text-xs font-mono text-[var(--siphon-ink-subtle)]">{p.id}</div>
                        </td>
                        <td className="py-3.5 px-4 text-xs text-[var(--siphon-ink-secondary)]">
                          {TARGET_LABELS[p.targetClassification]}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-[var(--siphon-ink)] tabular-nums">
                          {p.phase}
                        </td>
                        <td className="py-3.5 px-6 text-right">
                          <button
                            type="button"
                            onClick={() => onSelectProject(p.id)}
                            className={`text-xs font-medium px-3.5 py-1.5 rounded-full whitespace-nowrap transition-colors ${
                              isSelected
                                ? 'text-[var(--siphon-ink-subtle)] cursor-default'
                                : 'siphon-btn-secondary cursor-pointer'
                            }`}
                          >
                            {isSelected ? 'Selected' : 'Open'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <p className="text-xs leading-relaxed text-[var(--siphon-ink-subtle)] border-t border-[var(--siphon-divider)] pt-4">
        Storage notice: Local files under <span className="font-mono">smp-workspace/</span> persist during this runtime session. Because container storage may reset on redeploy, export a <span className="font-mono">.tar.gz</span> archive and companion <span className="font-mono">SHA256SUMS.txt</span> after every approval gate.
      </p>
    </div>
  );
}
