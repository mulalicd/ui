import {useState, type FormEvent} from 'react';
import {Lock, ShieldAlert, Unlock} from 'lucide-react';
import {
  TARGET_LABELS,
  api,
  formatDateTime,
  type EvidenceLabel,
  type GateActor,
  type GateDisposition,
  type GateId,
  type PhaseId,
  type ProjectDetail,
  type StopReason,
  type TargetClassification,
} from '../lib/api.ts';

interface GatesViewProps {
  project: ProjectDetail | null;
  onRefresh: () => Promise<void>;
}

const PHASES: Array<{id: PhaseId; label: string}> = [
  {id: 'P0', label: 'Intake'},
  {id: 'P1', label: 'Forensics'},
  {id: 'P2', label: 'Spec'},
  {id: 'P3', label: 'Owner review'},
  {id: 'P4', label: 'Implement'},
  {id: 'P5', label: 'Verify'},
  {id: 'P6', label: 'Defects'},
  {id: 'P7', label: 'Acceptance'},
];

const STOP_REASONS: StopReason[] = [
  'MISSING_REFERENCE',
  'INSUFFICIENT_EVIDENCE',
  'UNAPPROVED_DEPENDENCY',
  'ENVIRONMENT_MISMATCH',
  'SECURITY_OR_PRIVACY_RISK',
  'DAMAGE_RISK',
  'SCOPE_EXCEEDED',
  'PROTOCOL_CONFLICT',
];

const EVIDENCE_LABELS: EvidenceLabel[] = [
  'VERIFIED',
  'MEASURED',
  'INFERRED',
  'ASSUMED',
  'UNKNOWN',
  'N/A',
];

const DISPOSITIONS: GateDisposition[] = [
  'APPROVED',
  'APPROVED_WITH_CONDITIONS',
  'REQUEST_MORE_ANALYSIS',
  'REJECTED',
  'CHANGE_SCOPE',
  'RECOMMENDED_FOR_REVIEW',
];

export function GatesView({project, onRefresh}: GatesViewProps) {
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [guardResult, setGuardResult] = useState<{allowed: boolean; message: string} | null>(null);

  // Spec draft state
  const [specTitle, setSpecTitle] = useState('');
  const [specSummary, setSpecSummary] = useState('');
  const [specTarget, setSpecTarget] = useState<TargetClassification>(
    project?.manifest.targetClassification ?? 'local_standalone'
  );
  const [specLabel, setSpecLabel] = useState<EvidenceLabel>('INFERRED');
  const [specUnknowns, setSpecUnknowns] = useState('');

  // Gate decision state
  const [gateId, setGateId] = useState<GateId>('G2');
  const [actor, setActor] = useState<GateActor>('OWNER');
  const [disposition, setDisposition] = useState<GateDisposition>('APPROVED');
  const [notes, setNotes] = useState('');

  // Stop condition state
  const [stopReason, setStopReason] = useState<StopReason>('INSUFFICIENT_EVIDENCE');
  const [stopDetail, setStopDetail] = useState('');

  // Backward phase rollback state
  const [pendingRollback, setPendingRollback] = useState<PhaseId | null>(null);
  const [rollbackReason, setRollbackReason] = useState('');

  if (!project) {
    return (
      <div className="space-y-6">
        <div className="space-y-2.5">
          <h1 className="siphon-display text-[2.25rem] sm:text-[2.75rem] leading-[1.06] text-[var(--siphon-ink)]">
            Phases, gates, and write firewall
          </h1>
        </div>
        <div className="siphon-card p-8 text-sm text-[var(--siphon-ink-muted)]">
          Select or create a project in Overview to manage phases, specs, and owner approval gates.
        </div>
      </div>
    );
  }

  const currentIdx = PHASES.findIndex((p) => p.id === project.manifest.phase);

  async function handleSaveSpec(e: FormEvent) {
    e.preventDefault();
    if (!project) return;
    setError(null);
    setNotice(null);
    setGuardResult(null);
    try {
      const doc = await api.saveSpecDraft(project.manifest.id, {
        title: specTitle,
        summary: specSummary,
        targetClassification: specTarget,
        evidenceLabel: specLabel,
        openUnknowns: specUnknowns
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setNotice(
        `Saved immutable spec v${doc.specVersion} (sha256 ${doc.specSha256.slice(0, 12)}). Any prior G2 approval is now STALE.`
      );
      setSpecTitle('');
      setSpecSummary('');
      setSpecUnknowns('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save spec draft.');
    }
  }

  async function handleRecordGate(e: FormEvent) {
    e.preventDefault();
    if (!project) return;
    setError(null);
    setNotice(null);
    setGuardResult(null);
    try {
      const rec = await api.recordGate(project.manifest.id, {
        gateId,
        actor,
        disposition,
        notes,
      });
      setNotice(`Recorded ${rec.gateId} = ${rec.disposition} by ${rec.actor} (${rec.id}).`);
      setNotes('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gate decision rejected.');
    }
  }

  async function handlePhaseTransition(next: PhaseId, reason?: string) {
    if (!project) return;
    const nextIdx = PHASES.findIndex((p) => p.id === next);
    if (nextIdx < currentIdx && !reason) {
      setPendingRollback(next);
      setRollbackReason('');
      setError(null);
      setNotice(null);
      return;
    }
    setError(null);
    setNotice(null);
    setGuardResult(null);
    try {
      const updated = await api.transitionPhase(project.manifest.id, next, reason);
      setPendingRollback(null);
      setRollbackReason('');
      setNotice(
        reason
          ? `Phase rolled back to ${updated.phase} (${reason}).`
          : `Phase transitioned to ${updated.phase}.`
      );
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Phase transition blocked.');
    }
  }

  async function handleConfirmRollback(e: FormEvent) {
    e.preventDefault();
    if (!pendingRollback) return;
    await handlePhaseTransition(pendingRollback, rollbackReason.trim());
  }

  async function handleGuardCheck() {
    if (!project) return;
    setError(null);
    try {
      const res = await api.checkTargetGuard(project.manifest.id);
      setGuardResult({
        allowed: true,
        message: `Target write ALLOWED in ${res.phase} (bound spec ${res.specSha256.slice(0, 12)}).`,
      });
    } catch (err) {
      setGuardResult({
        allowed: false,
        message: err instanceof Error ? err.message : 'Target write blocked.',
      });
    }
  }

  async function handleRaiseStop(e: FormEvent) {
    e.preventDefault();
    if (!project) return;
    setError(null);
    setNotice(null);
    try {
      const rec = await api.raiseStop(project.manifest.id, {
        reason: stopReason,
        detail: stopDetail,
        raisedBy: 'ACA',
      });
      setStopDetail('');
      setNotice(`Raised stop condition ${rec.id} (${rec.reason}).`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to raise stop condition.');
    }
  }

  async function handleClearStop(stopId: string) {
    if (!project) return;
    setError(null);
    try {
      await api.clearStop(project.manifest.id, stopId, 'OWNER', 'Cleared via Owner console.');
      setNotice(`Owner cleared stop condition ${stopId}.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to clear stop condition.');
    }
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2.5">
          <h1 className="siphon-display text-[2.25rem] sm:text-[2.75rem] leading-[1.06] text-[var(--siphon-ink)]">
            Phases, gates, and write firewall
          </h1>
          <p className="text-sm sm:text-[15px] leading-relaxed text-[var(--siphon-ink-muted)] max-w-2xl">
            Enforces sequential SMP phases (<span className="font-mono text-[var(--siphon-ink)]">P0–P7</span>), hash-bound owner approvals (<span className="font-mono text-[var(--siphon-ink)]">G1–G5</span>), automatic <span className="font-mono text-[var(--siphon-ink)]">STALE</span> invalidation on spec edits, and strict separation between <span className="font-mono text-[var(--siphon-ink)]">OWNER</span> and <span className="font-mono text-[var(--siphon-ink)]">ACA</span>.
          </p>
        </div>
        <button
          type="button"
          onClick={handleGuardCheck}
          className="siphon-btn-secondary inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer"
        >
          {guardResult?.allowed ? <Unlock className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
          Check write guard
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
      {guardResult && (
        <div
          className={`px-4 py-3 text-sm ${
            guardResult.allowed ? 'siphon-alert-ok' : 'siphon-alert-warn'
          }`}
        >
          <span className="font-semibold">
            {guardResult.allowed ? 'Firewall open: ' : 'Firewall locked (409): '}
          </span>
          {guardResult.message}
        </div>
      )}

      {/* Phase progression */}
      <section className="siphon-card p-6 sm:p-7">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
            Phase sequence (SMP-002.1)
          </h2>
          <span className="text-xs text-[var(--siphon-ink-muted)] font-mono">
            Active: {project.manifest.phase}
          </span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
          {PHASES.map((p, idx) => {
            const isCurrent = p.id === project.manifest.phase;
            const isPast = idx < currentIdx;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => handlePhaseTransition(p.id)}
                className={`px-3 py-2.5 text-left rounded-xl border transition-all whitespace-nowrap cursor-pointer ${
                  isCurrent
                    ? 'bg-[var(--siphon-accent-bg)] text-[var(--siphon-accent-ink)] border-[var(--siphon-accent-bg)]'
                    : isPast
                      ? 'bg-[var(--siphon-surface-subtle)] text-[var(--siphon-ink-secondary)] border-[var(--siphon-border)] hover:bg-[var(--siphon-surface-hover)]'
                      : 'bg-[var(--siphon-glass)] text-[var(--siphon-ink)] border-[var(--siphon-border)] hover:border-[var(--siphon-border-strong)] hover:bg-[var(--siphon-surface-hover)]'
                }`}
              >
                <div className="text-xs font-mono font-semibold">{p.id}</div>
                <div
                  className={`text-xs truncate ${
                    isCurrent ? 'opacity-80' : 'text-[var(--siphon-ink-muted)]'
                  }`}
                >
                  {p.label}
                </div>
              </button>
            );
          })}
        </div>
        {pendingRollback && (
          <form
            onSubmit={handleConfirmRollback}
            className="mt-5 pt-4 border-t border-[var(--siphon-divider)] flex flex-wrap items-end gap-3"
          >
            <div className="flex-1 min-w-[220px]">
              <label
                htmlFor="rollback-reason"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Reason for rolling back from {project.manifest.phase} to {pendingRollback} (logged as PHASE_ROLLBACK)
              </label>
              <input
                id="rollback-reason"
                type="text"
                required
                minLength={3}
                value={rollbackReason}
                onChange={(e) => setRollbackReason(e.target.value)}
                placeholder="e.g. New reference evidence requires re-running forensics"
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
            <button
              type="submit"
              className="siphon-btn-primary px-4 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer"
            >
              Confirm rollback
            </button>
            <button
              type="button"
              onClick={() => {
                setPendingRollback(null);
                setRollbackReason('');
              }}
              className="siphon-btn-secondary px-4 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer"
            >
              Cancel
            </button>
          </form>
        )}
      </section>

      {/* Active Gate Summary */}
      <section className="siphon-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--siphon-divider)] flex flex-wrap items-center justify-between gap-2">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
            Approval gates
          </h2>
          <span className="text-xs font-mono text-[var(--siphon-ink-muted)]">
            Active spec:{' '}
            {project.manifest.activeSpecVersion > 0
              ? `v${project.manifest.activeSpecVersion} · ${project.manifest.activeSpecSha256?.slice(0, 12)}`
              : 'none'}
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="siphon-table-head text-xs font-medium">
                <th className="py-2.5 px-6">Gate</th>
                <th className="py-2.5 px-4">Effective status</th>
                <th className="py-2.5 px-4">Bound artifact hash</th>
                <th className="py-2.5 px-6">Last decision</th>
              </tr>
            </thead>
            <tbody className="text-sm">
              {project.gates.map((g) => (
                <tr key={g.gateId} className="siphon-table-row">
                  <td className="py-3.5 px-6 font-mono font-medium text-[var(--siphon-ink)]">
                    {g.gateId}
                  </td>
                  <td className="py-3.5 px-4 text-xs font-mono">
                    <span
                      className={
                        g.effectiveStatus === 'APPROVED' ||
                        g.effectiveStatus === 'APPROVED_WITH_CONDITIONS'
                          ? 'text-[var(--siphon-ok-ink)] font-semibold'
                          : g.effectiveStatus === 'STALE' || g.effectiveStatus === 'REJECTED'
                            ? 'text-[var(--siphon-err-ink)] font-semibold'
                            : 'text-[var(--siphon-ink-muted)]'
                      }
                    >
                      {g.effectiveStatus}
                    </span>
                    {g.staleReason && (
                      <div className="font-sans text-[var(--siphon-err-ink)] mt-0.5">
                        {g.staleReason}
                      </div>
                    )}
                  </td>
                  <td className="py-3.5 px-4 font-mono text-xs text-[var(--siphon-ink-secondary)]">
                    {g.latest
                      ? `${g.latest.artifactPath} · ${g.latest.artifactSha256.slice(0, 12)}`
                      : '—'}
                  </td>
                  <td className="py-3.5 px-6 text-xs text-[var(--siphon-ink-secondary)]">
                    {g.latest
                      ? `${g.latest.actor} · ${formatDateTime(g.latest.timestamp)} · ${g.latest.notes}`
                      : 'No decision recorded'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Minimal immutable spec draft form */}
        <section className="siphon-card p-6 sm:p-7">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)] mb-1">
            Save versioned spec draft (SMP-015.1)
          </h2>
          <p className="text-xs leading-relaxed text-[var(--siphon-ink-muted)] mb-5">
            Writes a read-only <span className="font-mono text-[var(--siphon-ink)]">reconstruction-spec.vN.json</span>. Updating the spec automatically marks any prior <span className="font-mono text-[var(--siphon-ink)]">G2</span> approval as <span className="font-mono text-[var(--siphon-ink)]">STALE</span>.
          </p>
          <form onSubmit={handleSaveSpec} className="space-y-4">
            <div>
              <label
                htmlFor="spec-title"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Spec title
              </label>
              <input
                id="spec-title"
                type="text"
                required
                minLength={3}
                value={specTitle}
                onChange={(e) => setSpecTitle(e.target.value)}
                placeholder="e.g. Initial layout baseline"
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="spec-summary"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Summary
              </label>
              <textarea
                id="spec-summary"
                required
                minLength={5}
                rows={2}
                value={specSummary}
                onChange={(e) => setSpecSummary(e.target.value)}
                placeholder="Observed geometry, states, and known constraints."
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="spec-target"
                  className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
                >
                  Target scope
                </label>
                <select
                  id="spec-target"
                  value={specTarget}
                  onChange={(e) => setSpecTarget(e.target.value as TargetClassification)}
                  className="siphon-input w-full px-3.5 py-2.5 text-sm"
                >
                  {Object.entries(TARGET_LABELS).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="spec-label"
                  className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
                >
                  Evidence label
                </label>
                <select
                  id="spec-label"
                  value={specLabel}
                  onChange={(e) => setSpecLabel(e.target.value as EvidenceLabel)}
                  className="siphon-input w-full px-3.5 py-2.5 text-sm"
                >
                  {EVIDENCE_LABELS.map((l) => (
                    <option key={l} value={l}>
                      {l}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div>
              <label
                htmlFor="spec-unknowns"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Open unknowns (one per line)
              </label>
              <textarea
                id="spec-unknowns"
                rows={2}
                value={specUnknowns}
                onChange={(e) => setSpecUnknowns(e.target.value)}
                placeholder="Hover transition timing not visible in static screenshot"
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
            <button
              type="submit"
              className="siphon-btn-primary px-5 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer"
            >
              Save spec version
            </button>
          </form>
        </section>

        {/* Record gate decision */}
        <section className="siphon-card p-6 sm:p-7">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)] mb-1">
            Record gate decision
          </h2>
          <p className="text-xs leading-relaxed text-[var(--siphon-ink-muted)] mb-5">
            Bound to the active artifact SHA-256. Selecting <span className="font-mono text-[var(--siphon-ink)]">ACA</span> with an approval disposition is rejected (403) per SMP-000.1 / SMP-013.6.
          </p>
          <form onSubmit={handleRecordGate} className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="gate-id"
                  className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
                >
                  Gate
                </label>
                <select
                  id="gate-id"
                  value={gateId}
                  onChange={(e) => setGateId(e.target.value as GateId)}
                  className="siphon-input w-full px-3.5 py-2.5 text-sm"
                >
                  {(['G1', 'G2', 'G3', 'G4', 'G5'] as GateId[]).map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="gate-actor"
                  className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
                >
                  Actor
                </label>
                <select
                  id="gate-actor"
                  value={actor}
                  onChange={(e) => setActor(e.target.value as GateActor)}
                  className="siphon-input w-full px-3.5 py-2.5 text-sm"
                >
                  <option value="OWNER">OWNER</option>
                  <option value="ACA">ACA</option>
                </select>
              </div>
            </div>
            <p className="siphon-card-muted text-xs leading-relaxed text-[var(--siphon-ink-secondary)] px-3.5 py-2.5">
              Single-Owner MVP limitation: every request runs inside one authenticated{' '}
              <span className="font-mono text-[var(--siphon-ink)]">OWNER</span> session (no separate{' '}
              <span className="font-mono text-[var(--siphon-ink)]">ACA</span> credential in this release). Provenance (
              <span className="font-mono text-[var(--siphon-ink)]">authenticatedActor</span>,{' '}
              <span className="font-mono text-[var(--siphon-ink)]">authSource</span>,{' '}
              <span className="font-mono text-[var(--siphon-ink)]">requestedLabel</span>) is recorded immutably; backend rules continue rejecting{' '}
              <span className="font-mono text-[var(--siphon-ink)]">ACA</span> approvals, rejections, overrides, and stop clears (403).
            </p>
            <div>
              <label
                htmlFor="gate-disp"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Disposition
              </label>
              <select
                id="gate-disp"
                value={disposition}
                onChange={(e) => setDisposition(e.target.value as GateDisposition)}
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              >
                {DISPOSITIONS.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label
                htmlFor="gate-notes"
                className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
              >
                Decision notes
              </label>
              <textarea
                id="gate-notes"
                required
                minLength={3}
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Rationale referencing inspected evidence or conditions."
                className="siphon-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
            <button
              type="submit"
              className="siphon-btn-primary px-5 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer"
            >
              Record decision
            </button>
          </form>
        </section>
      </div>

      {/* Stop conditions */}
      <section className="siphon-card p-6 sm:p-7 space-y-5">
        <div>
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
            Stop conditions (SMP-002.9)
          </h2>
          <p className="text-xs leading-relaxed text-[var(--siphon-ink-muted)] mt-1">
            Any active stop blocks phase transitions and target writes until explicitly cleared by OWNER.
          </p>
        </div>

        <form onSubmit={handleRaiseStop} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-4">
            <label
              htmlFor="stop-reason"
              className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
            >
              Reason
            </label>
            <select
              id="stop-reason"
              value={stopReason}
              onChange={(e) => setStopReason(e.target.value as StopReason)}
              className="siphon-input w-full px-3.5 py-2.5 text-sm"
            >
              {STOP_REASONS.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-6">
            <label
              htmlFor="stop-detail"
              className="block text-xs font-medium text-[var(--siphon-ink-secondary)] mb-1.5"
            >
              Detail
            </label>
            <input
              id="stop-detail"
              type="text"
              required
              minLength={3}
              value={stopDetail}
              onChange={(e) => setStopDetail(e.target.value)}
              placeholder="Describe blocking uncertainty or risk."
              className="siphon-input w-full px-3.5 py-2.5 text-sm"
            />
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              className="siphon-btn-secondary w-full inline-flex items-center justify-center gap-1.5 px-3 py-2.5 text-sm font-medium whitespace-nowrap cursor-pointer"
            >
              <ShieldAlert className="w-4 h-4" />
              Raise stop
            </button>
          </div>
        </form>

        {project.activeStops.length > 0 && (
          <div className="border-t border-[var(--siphon-divider)] pt-4 space-y-2.5">
            {project.activeStops.map((s) => (
              <div
                key={s.id}
                className="siphon-alert-error flex flex-wrap items-center justify-between gap-3 py-3 px-4 text-sm"
              >
                <div>
                  <span className="font-mono text-xs font-semibold">{s.id}</span>
                  <span className="mx-2 opacity-60">·</span>
                  <span className="font-mono text-xs">{s.reason}</span>
                  <div className="text-xs opacity-90 mt-0.5">{s.detail}</div>
                </div>
                <button
                  type="button"
                  onClick={() => handleClearStop(s.id)}
                  className="siphon-btn-secondary px-3.5 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer"
                >
                  Clear as Owner
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
