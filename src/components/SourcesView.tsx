import {useRef, useState, type FormEvent} from 'react';
import {ShieldCheck, Upload} from 'lucide-react';
import {
  api,
  formatBytes,
  formatDateTime,
  type ProjectDetail,
  type SourceIntegrityReport,
} from '../lib/api.ts';

interface SourcesViewProps {
  project: ProjectDetail | null;
  onRefresh: () => Promise<void>;
}

export function SourcesView({project, onRefresh}: SourcesViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [relevantRange, setRelevantRange] = useState('full');
  const [uploading, setUploading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [integrityReport, setIntegrityReport] = useState<SourceIntegrityReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!project) {
    return (
      <div className="space-y-6">
        <div className="space-y-2.5">
          <h1 className="siphon-display text-[2.25rem] sm:text-[2.75rem] leading-[1.06] text-[var(--siphon-ink)]">
            Source intake and integrity
          </h1>
        </div>
        <div className="siphon-card p-8 text-sm text-[var(--siphon-ink-muted)]">
          Select or create a project in Overview before registering reference sources.
        </div>
      </div>
    );
  }

  async function handleUpload(e: FormEvent) {
    e.preventDefault();
    if (!project || !selectedFile) return;
    setError(null);
    setNotice(null);
    setUploading(true);
    try {
      const rec = await api.uploadSource(project.manifest.id, selectedFile, relevantRange);
      setNotice(`Registered ${rec.id} (${rec.originalFilename}, sha256 ${rec.sha256.slice(0, 12)}).`);
      setSelectedFile(null);
      setRelevantRange('full');
      if (fileInputRef.current) fileInputRef.current.value = '';
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed.');
    } finally {
      setUploading(false);
    }
  }

  async function handleVerify() {
    if (!project) return;
    setError(null);
    setVerifying(true);
    try {
      const report = await api.verifySources(project.manifest.id);
      setIntegrityReport(report);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Integrity verification failed.');
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2.5">
          <h1 className="siphon-display text-[2.25rem] sm:text-[2.75rem] leading-[1.06] text-[var(--siphon-ink)]">
            Source intake and integrity
          </h1>
          <p className="text-sm sm:text-[15px] leading-relaxed text-[var(--siphon-ink-muted)] max-w-2xl">
            Raw binary streaming upload with magic-byte validation, SHA-256 checksums, read-only (<span className="font-mono text-[var(--siphon-ink)]">0444</span>) original preservation, and automatic <span className="font-mono text-[var(--siphon-ink)]">ffprobe</span> / ImageMagick metadata probing.
          </p>
        </div>
        <button
          type="button"
          onClick={handleVerify}
          disabled={verifying || project.sources.length === 0}
          className="siphon-btn-secondary inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <ShieldCheck className="w-4 h-4" />
          {verifying ? 'Verifying...' : 'Verify checksums'}
        </button>
      </div>

      {error && (
        <div role="alert" className="siphon-alert-error px-4 py-3 text-sm">
          {error}
        </div>
      )}
      {notice && (
        <div className="siphon-alert-ok px-4 py-3 text-sm">
          {notice}
        </div>
      )}

      {integrityReport && (
        <section
          className={`px-5 py-4 text-sm ${
            integrityReport.allOk ? 'siphon-alert-ok' : 'siphon-alert-error'
          }`}
        >
          <div className="font-semibold">
            {integrityReport.allOk
              ? `Integrity check passed (${integrityReport.items.length}/${integrityReport.items.length} originals match recorded SHA-256)`
              : 'P0 Integrity Failure detected — original file or hash-chained ledger check failed'}
          </div>
          <div className="mt-1 text-xs font-mono opacity-80">
            Checked at {formatDateTime(integrityReport.checkedAt)}
          </div>
          {integrityReport.ledgerIntegrity.length > 0 && (
            <div className="mt-3 pt-2.5 border-t border-current/20">
              <div className="text-xs font-medium mb-1">Hash-chained ledger status</div>
              <ul className="space-y-0.5 text-xs font-mono">
                {integrityReport.ledgerIntegrity.map((ledger) => (
                  <li key={ledger.file}>
                    {ledger.file} · {ledger.status} · {ledger.totalLines} line{ledger.totalLines === 1 ? '' : 's'}
                    {ledger.brokenAtLine ? ` · broken at line ${ledger.brokenAtLine}` : ''}
                    {ledger.reason ? ` (${ledger.reason})` : ''}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {!integrityReport.allOk && integrityReport.items.some((i) => i.status !== 'OK') && (
            <ul className="mt-3 space-y-1 text-xs font-mono">
              {integrityReport.items
                .filter((i) => i.status !== 'OK')
                .map((i) => (
                  <li key={i.id}>
                    {i.id} · {i.status} · severity={i.severity} · expected={i.expectedSha256.slice(0, 12)} · actual={i.actualSha256?.slice(0, 12) ?? 'missing'}
                  </li>
                ))}
            </ul>
          )}
        </section>
      )}

      <section className="siphon-card p-6 sm:p-7">
        <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)] mb-1">
          Upload reference file
        </h2>
        <p className="text-xs leading-relaxed text-[var(--siphon-ink-muted)] mb-5">
          Accepted signatures: PNG, GIF, JPEG, WebP, MP4, WebM, SVG, HTML, JSON (max 100 MB). Originals cannot be overwritten once registered.
        </p>
        <form onSubmit={handleUpload} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-6">
            <label
              htmlFor="src-file"
              className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
            >
              Reference file
            </label>
            <input
              ref={fileInputRef}
              id="src-file"
              type="file"
              required
              accept=".png,.gif,.jpg,.jpeg,.webp,.mp4,.webm,.svg,.html,.htm,.json"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              className="siphon-file-input block w-full text-sm text-[var(--siphon-ink-secondary)]"
            />
          </div>
          <div className="md:col-span-3">
            <label
              htmlFor="src-range"
              className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
            >
              Relevant scene or range
            </label>
            <input
              id="src-range"
              type="text"
              value={relevantRange}
              onChange={(e) => setRelevantRange(e.target.value)}
              placeholder="full or 0:00–0:12"
              className="siphon-input w-full px-3.5 py-2.5 text-sm"
            />
          </div>
          <div className="md:col-span-3">
            <button
              type="submit"
              disabled={!selectedFile || uploading}
              className="siphon-btn-primary w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              <Upload className="w-4 h-4" />
              {uploading ? 'Uploading...' : 'Register source'}
            </button>
          </div>
        </form>
      </section>

      <section className="siphon-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--siphon-divider)] flex items-center justify-between gap-2">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
            Source inventory (SMP-003.1)
          </h2>
          <span className="text-xs text-[var(--siphon-ink-muted)] font-mono tabular-nums whitespace-nowrap">
            {project.sources.length} registered
          </span>
        </div>

        {project.sources.length === 0 ? (
          <div className="px-6 py-12 text-sm text-[var(--siphon-ink-muted)] text-center">
            No reference sources registered yet. Upload a screenshot, GIF, video, SVG, HTML, or JSON file above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="siphon-table-head text-xs font-medium">
                  <th className="py-2.5 px-6">Source</th>
                  <th className="py-2.5 px-4">Type & MIME</th>
                  <th className="py-2.5 px-4">Measured properties</th>
                  <th className="py-2.5 px-4 text-right">Size</th>
                  <th className="py-2.5 px-6">SHA-256 & Status</th>
                </tr>
              </thead>
              <tbody className="text-sm align-top">
                {project.sources.map((src) => {
                  const integrity = integrityReport?.items.find((i) => i.id === src.id);
                  return (
                    <tr key={src.id} className="siphon-table-row">
                      <td className="py-3.5 px-6">
                        <div className="font-mono text-xs text-[var(--siphon-ink-subtle)]">{src.id}</div>
                        <div className="font-medium text-[var(--siphon-ink)] break-all">
                          {src.originalFilename}
                        </div>
                        <div className="text-xs text-[var(--siphon-ink-muted)] mt-0.5">
                          Range: {src.relevantRange} · {formatDateTime(src.receivedAt)}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-[var(--siphon-ink-secondary)]">
                        <div>{src.sourceType}</div>
                        <div className="font-mono text-[var(--siphon-ink-subtle)]">{src.mimeType}</div>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-[var(--siphon-ink-secondary)] font-mono tabular-nums">
                        {src.probe.probeStatus === 'MEASURED' ? (
                          <div>
                            {src.probe.width && src.probe.height
                              ? `${src.probe.width}x${src.probe.height}`
                              : 'unknown dims'}
                            {typeof src.probe.durationSec === 'number'
                              ? ` · ${src.probe.durationSec.toFixed(2)}s`
                              : ''}
                            {src.probe.fps ? ` · ${src.probe.fps} fps` : ''}
                            <div className="text-[var(--siphon-ink-subtle)] font-sans mt-0.5">
                              {src.probe.probeTool} · MEASURED
                            </div>
                          </div>
                        ) : (
                          <div className="text-[var(--siphon-ink-muted)] font-sans">
                            {src.probe.probeNote ?? 'No binary probe'}
                          </div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 text-right text-xs font-mono tabular-nums text-[var(--siphon-ink-secondary)] whitespace-nowrap">
                        {formatBytes(src.byteSize)}
                      </td>
                      <td className="py-3.5 px-6 text-xs font-mono">
                        <div className="text-[var(--siphon-ink)]">{src.sha256.slice(0, 16)}…</div>
                        <div
                          className={`mt-0.5 font-sans ${
                            integrity
                              ? integrity.status === 'OK'
                                ? 'text-[var(--siphon-ok-ink)] font-medium'
                                : 'text-[var(--siphon-err-ink)] font-semibold'
                              : 'text-[var(--siphon-ink-muted)]'
                          }`}
                        >
                          {integrity ? `${integrity.status}` : src.inspectionStatus}
                        </div>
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
  );
}
