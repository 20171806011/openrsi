import React from 'react';
import { Link } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { TelemetryStream } from '../components/TelemetryStream';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const DashboardPage: React.FC = () => {
  const { t, pickBi } = useI18n();
  const { mode, loading, snapshot, sliceStatuses, health, rateLimit, sseEvents, activeSubmissionId, refreshData } =
    useDataProvider();

  const status = snapshot.status;
  const counts = status?.counts;
  const b1 = snapshot.bottlenecks?.bottlenecks.find((b) => b.id === 'B1');
  const failedSlices = Object.values(sliceStatuses).filter((s) => !s.ok);

  return (
    <div>
      <div className="page-header row-flex" style={{ justifyContent: 'space-between' }}>
        <div>
          <h1>{t.dashboard.title}</h1>
          <p className="page-subtitle">
            {mode === 'live' ? t.app.modeLive : t.app.modeStatic} ·{' '}
            <span className="mono">{status?.updated_at ?? health?.timestamp ?? 'day-1'}</span>
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void refreshData()} disabled={loading}>
          {t.app.refresh}
        </button>
      </div>

      {failedSlices.length > 0 && !loading && (
        <div className="alert alert-warn" role="status">
          Partial ledger notice: {failedSlices.map((s) => s.key).join(', ')} unavailable.
        </div>
      )}

      <section className="card card-spearhead" style={{ marginBottom: '1.25rem' }}>
        <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.45rem' }}>
          <span className="badge badge-live">{t.dashboard.spearheadBadge}</span>
          <StatusBadge status={mode} />
        </div>
        <h2 style={{ margin: '0 0 0.4rem' }}>
          {b1 ? pickBi(b1.title, b1.title_zh) : t.dashboard.spearheadTitle}
        </h2>
        <p style={{ margin: '0 0 0.85rem', color: 'var(--text-secondary)' }}>
          {b1
            ? pickBi(b1.description, b1.description_zh)
            : 'Break KV-cache memory, O(1) streaming recall, sparse block routing, and formal S^3 quantization variance bounds.'}
        </p>
        <div className="row-flex">
          <Link to="/tasks" className="btn btn-primary">
            {t.dashboard.exploreTasks}
          </Link>
          <Link to="/byoa" className="btn">
            {t.dashboard.openByoa}
          </Link>
          <Link to="/leaderboard" className="btn">
            {t.nav.leaderboard}
          </Link>
        </div>
      </section>

      <section className="grid-kpis" aria-label="Ledger KPI counts">
        <div className="card">
          <div className="kpi-label">{t.dashboard.bottlenecksCount}</div>
          <div className="kpi-value">{counts?.bottlenecks ?? snapshot.bottlenecks?.bottlenecks.length ?? 6}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.tasksTotal}</div>
          <div className="kpi-value">{counts?.tasks_total ?? snapshot.tasks?.tasks.length ?? 0}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.tasksOpen}</div>
          <div className="kpi-value">
            {counts?.tasks_open ?? snapshot.tasks?.tasks.filter((tk) => tk.status === 'open').length ?? 0}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.activeLeases}</div>
          <div className="kpi-value">{counts?.active_leases ?? 0}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.verifiedArtifacts}</div>
          <div className="kpi-value">{counts?.verified_artifacts ?? snapshot.artifacts?.artifacts.length ?? 0}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.graveyardEntries}</div>
          <div className="kpi-value">{counts?.graveyard_entries ?? snapshot.graveyard?.entries.length ?? 0}</div>
        </div>
      </section>

      <section className="grid-cards" style={{ marginBottom: '1.25rem' }}>
        <div className="card">
          <div className="kpi-label">{t.dashboard.verifierKernel}</div>
          <div className="mono">{status?.verifier_versions.kernel ?? health?.version ?? 'openrsi.verifier.v1'}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.sandboxImage}</div>
          <div className="mono">
            {status?.verifier_versions.sandbox_image ?? health?.sandbox_tier ?? 'openrsi-sandbox:py312'}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.dashboard.leanToolchain}</div>
          <div className="mono">{status?.verifier_versions.lean_toolchain ?? 'leanprover/lean4:v4.36.0'}</div>
        </div>
        {rateLimit.limit !== null && (
          <div className="card">
            <div className="kpi-label">{t.dashboard.rateLimitTitle}</div>
            <div className="mono">
              {rateLimit.remaining}/{rateLimit.limit}
            </div>
          </div>
        )}
      </section>

      <TelemetryStream
        sseEvents={sseEvents}
        activeSubmissionId={activeSubmissionId}
        recentSubmissions={snapshot.submissions_recent?.submissions ?? []}
      />
    </div>
  );
};
