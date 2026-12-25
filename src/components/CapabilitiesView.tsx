import {useState} from 'react';
import {Play, RefreshCw} from 'lucide-react';
import {
  api,
  formatDateTime,
  type CapabilitiesPayload,
  type CdpSmokeTestReport,
} from '../lib/api.ts';

interface CapabilitiesViewProps {
  capabilities: CapabilitiesPayload | null;
  onRefresh: () => Promise<void>;
}

const STATE_LABEL: Record<string, {text: string; cls: string}> = {
  AVAILABLE_VERIFIED: {text: 'Available & verified', cls: 'text-[var(--siphon-ok-ink)] font-medium'},
  AVAILABLE_UNTESTED: {text: 'Available (untested)', cls: 'text-[var(--siphon-warn-ink)] font-medium'},
  REQUIRES_CONFIG: {text: 'Requires configuration', cls: 'text-[var(--siphon-warn-ink)] font-medium'},
  REQUIRES_DEPENDENCY: {text: 'Requires dependency', cls: 'text-[var(--siphon-ink-secondary)]'},
  NOT_AVAILABLE: {text: 'Not available', cls: 'text-[var(--siphon-ink-subtle)]'},
  OUT_OF_SCOPE: {text: 'Out of scope (v1)', cls: 'text-[var(--siphon-ink-subtle)]'},
};

export function CapabilitiesView({capabilities, onRefresh}: CapabilitiesViewProps) {
  const [running, setRunning] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [report, setReport] = useState<CdpSmokeTestReport | null>(
    capabilities?.lastCdpReport ?? null
  );
  const [error, setError] = useState<string | null>(null);

  const activeReport = report ?? capabilities?.lastCdpReport ?? null;

  async function handleRefresh() {
    setError(null);
    setRefreshing(true);
    try {
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Capability probe failed.');
    } finally {
      setRefreshing(false);
    }
  }

  async function handleRunCdp() {
    setError(null);
    setRunning(true);
    try {
      const res = await api.runCdpSmokeTest();
      setReport(res);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CDP smoke test failed.');
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2.5">
          <h1 className="siphon-display text-[2.25rem] sm:text-[2.75rem] leading-[1.06] text-[var(--siphon-ink)]">
            Runtime capabilities and CDP probe
          </h1>
          <p className="text-sm sm:text-[15px] leading-relaxed text-[var(--siphon-ink-muted)] max-w-2xl">
            Live environment probe adhering to SMP-016.7 six-state reporting. No browser automation or capture domain is reported as verified until empirically tested against local Chromium.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRefresh}
            disabled={refreshing}
            className="siphon-btn-secondary inline-flex items-center gap-2 px-3.5 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" />
            Refresh
          </button>
          <button
            type="button"
            onClick={handleRunCdp}
            disabled={running}
            className="siphon-btn-primary inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Play className="w-4 h-4" />
            {running ? 'Running test...' : 'Run CDP smoke test'}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="siphon-alert-error px-4 py-3 text-sm">
          {error}
        </div>
      )}

      {/* Capability table */}
      <section className="siphon-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--siphon-divider)] flex flex-wrap items-center justify-between gap-2">
          <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
            Environment matrix (SMP-016.7)
          </h2>
          {capabilities && (
            <div className="text-xs text-[var(--siphon-ink-muted)] font-mono">
              Node {capabilities.nodeVersion} · {capabilities.platform} · Probed {formatDateTime(capabilities.probedAt)}
            </div>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="siphon-table-head text-xs font-medium">
                <th className="py-2.5 px-6">Capability</th>
                <th className="py-2.5 px-4">State</th>
                <th className="py-2.5 px-6">Detail</th>
              </tr>
            </thead>
            <tbody className="text-sm">
              {(capabilities?.items ?? []).map((item) => {
                const st = STATE_LABEL[item.state] ?? {
                  text: item.state,
                  cls: 'text-[var(--siphon-ink-muted)]',
                };
                return (
                  <tr key={item.id} className="siphon-table-row">
                    <td className="py-3.5 px-6">
                      <div className="font-medium text-[var(--siphon-ink)]">{item.name}</div>
                      {item.binaryPath && (
                        <div className="text-xs font-mono text-[var(--siphon-ink-subtle)] mt-0.5">
                          {item.binaryPath}
                        </div>
                      )}
                    </td>
                    <td className={`py-3.5 px-4 text-xs whitespace-nowrap ${st.cls}`}>
                      {st.text}
                    </td>
                    <td className="py-3.5 px-6 text-xs text-[var(--siphon-ink-secondary)]">
                      {item.detail}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Empirical CDP Smoke Test report */}
      <section className="siphon-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--siphon-divider)] flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="siphon-display text-2xl leading-tight text-[var(--siphon-ink)]">
              Raw CDP domain verification
            </h2>
            <p className="text-xs text-[var(--siphon-ink-muted)] mt-0.5">
              Tests headless Chromium 155 against a loopback-only HTML fixture (zero external network traffic).
            </p>
          </div>
          {activeReport && (
            <div className="text-xs font-mono text-[var(--siphon-ink-secondary)]">
              {activeReport.browserVersion.product ?? 'Chromium'} ·{' '}
              {activeReport.allPassed ? 'All verified' : 'Partial / failed'} ·{' '}
              {formatDateTime(activeReport.executedAt)}
            </div>
          )}
        </div>

        {!activeReport ? (
          <div className="px-6 py-12 text-sm text-[var(--siphon-ink-muted)] text-center">
            No CDP smoke test has been executed yet. Click{' '}
            <span className="font-medium text-[var(--siphon-ink)]">Run CDP smoke test</span> above to empirically verify capture, DOM, CSS, input, runtime error, and screencast domains.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="siphon-table-head text-xs font-medium">
                  <th className="py-2.5 px-6">Domain / Command</th>
                  <th className="py-2.5 px-4">Result</th>
                  <th className="py-2.5 px-4 text-right">Time</th>
                  <th className="py-2.5 px-6">Measured evidence</th>
                </tr>
              </thead>
              <tbody className="text-sm">
                {activeReport.checks.map((c) => (
                  <tr key={`${c.domain}-${c.command}`} className="siphon-table-row">
                    <td className="py-3.5 px-6">
                      <div className="font-medium text-[var(--siphon-ink)]">{c.domain}</div>
                      <div className="text-xs font-mono text-[var(--siphon-ink-subtle)]">
                        {c.command}
                      </div>
                    </td>
                    <td
                      className={`py-3.5 px-4 text-xs font-mono font-semibold whitespace-nowrap ${
                        c.status === 'VERIFIED'
                          ? 'text-[var(--siphon-ok-ink)]'
                          : 'text-[var(--siphon-err-ink)]'
                      }`}
                    >
                      {c.status}
                    </td>
                    <td className="py-3.5 px-4 text-right text-xs font-mono tabular-nums text-[var(--siphon-ink-secondary)] whitespace-nowrap">
                      {c.durationMs} ms
                    </td>
                    <td className="py-3.5 px-6 text-xs font-mono text-[var(--siphon-ink-secondary)]">
                      {c.error ? `Error: ${c.error}` : c.evidence}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
