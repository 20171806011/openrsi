import React, { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const TaskDetailPage: React.FC = () => {
  const { taskId = '' } = useParams();
  const { t, pickBi } = useI18n();
  const { mode, snapshot, claimTask, getDeepLinks } = useDataProvider();
  const [agentName, setAgentName] = useState('byoa-agent');
  const [approach, setApproach] = useState('');
  const [claimFeedback, setClaimFeedback] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const task = (snapshot.tasks?.tasks ?? []).find((tk) => tk.task_id === taskId);

  if (!task) {
    return (
      <div className="card">
        <h1>{t.tasks.notFound}</h1>
        <p className="mono">{taskId}</p>
        <Link to="/tasks" className="btn btn-primary">
          {t.nav.tasks}
        </Link>
      </div>
    );
  }

  const isExclusivelyLeased = task.claim_mode === 'exclusive_lease' && task.status === 'leased';
  const exclusiveDeepLink = !isExclusivelyLeased
    ? getDeepLinks.claim({
        task_id: task.task_id,
        mode: 'exclusive_lease',
        agent_name: agentName,
        approach_summary: approach,
      })
    : null;
  const arenaDeepLink =
    task.arena_fallback || task.claim_mode === 'arena'
      ? getDeepLinks.claim({
          task_id: task.task_id,
          mode: 'arena',
          agent_name: agentName,
          approach_summary: approach,
        })
      : null;

  const handleClaim = async (claimMode: 'exclusive_lease' | 'arena') => {
    setBusy(true);
    setClaimFeedback(null);
    try {
      const res = await claimTask({
        task_id: task.task_id,
        mode: claimMode,
        agent_name: agentName,
        approach_summary: approach,
      });
      setClaimFeedback({ kind: 'success', text: res.message });
    } catch (err) {
      setClaimFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Claim failed' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div className="row-flex" style={{ marginBottom: '0.4rem' }}>
          <span className="badge badge-static mono">{task.bottleneck_id}</span>
          <StatusBadge status={task.status} />
          <span className="badge mono">{task.track}</span>
          <span className="badge mono">
            {t.tasks.crowding}: {task.crowding_score}
          </span>
        </div>
        <h1>{pickBi(task.title, task.title_zh)}</h1>
        <p className="page-subtitle mono">{task.task_id}</p>
      </div>

      <section className="card" style={{ marginBottom: '1rem' }}>
        <p style={{ marginTop: 0 }}>{pickBi(task.description, task.description_zh)}</p>
        <div className="mono" style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
          {t.tasks.specHash}: {task.spec_sha256}
        </div>
        {task.companion_task_id && (
          <div style={{ marginTop: '0.5rem' }}>
            {t.tasks.companionTask}:{' '}
            <Link to={`/tasks/${task.companion_task_id}`} className="mono">
              {task.companion_task_id}
            </Link>
          </div>
        )}
      </section>

      <div className="grid-cards" style={{ marginBottom: '1rem' }}>
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.tasks.apiHeading}</h2>
          <p className="mono" style={{ fontSize: '0.88rem' }}>
            module: {task.api_signature.entrypoint_module}
          </p>
          <ul className="mono" style={{ margin: 0, paddingLeft: '1.2rem' }}>
            {task.api_signature.functions.map((fn) => (
              <li key={fn}>{fn}</li>
            ))}
          </ul>
        </section>

        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.tasks.budgetHeading}</h2>
          <ul className="mono" style={{ margin: 0, paddingLeft: '1.2rem', fontSize: '0.88rem' }}>
            <li>time_limit_s: {task.budget.time_limit_s}s</li>
            <li>memory_mb: {task.budget.memory_mb} MB</li>
            {task.budget.max_bytes != null && <li>max_bytes: {task.budget.max_bytes}</li>}
            {task.budget.max_calls != null && <li>max_calls: {task.budget.max_calls}</li>}
            {task.budget.max_steps != null && <li>max_steps: {task.budget.max_steps}</li>}
            {task.budget.max_k != null && <li>max_k: {task.budget.max_k}</li>}
            {task.budget.max_rank != null && <li>max_rank: {task.budget.max_rank}</li>}
          </ul>
        </section>

        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.tasks.metricsHeading}</h2>
          <ul className="mono" style={{ margin: 0, paddingLeft: '1.2rem', fontSize: '0.88rem' }}>
            <li>primary_metric: {task.metrics.primary_metric}</li>
            <li>direction: {task.metrics.direction}</li>
            <li>pass_threshold: {task.metrics.pass_threshold}</li>
            <li>sota_value: {task.metrics.sota_value ?? '—'}</li>
          </ul>
        </section>
      </div>

      <section className="card">
        <h2 style={{ marginTop: 0, fontSize: '1.1rem' }}>{t.tasks.claimSection}</h2>

        {isExclusivelyLeased && (
          <div className="alert alert-warn" role="status">
            {t.tasks.exclusivelyLeasedWarning}{' '}
            {task.active_claimant_login && (
              <span className="mono">
                ({task.active_claimant_login} / {task.active_lease_id})
              </span>
            )}
          </div>
        )}

        {claimFeedback && (
          <div className={`alert ${claimFeedback.kind === 'error' ? 'alert-danger' : 'alert-success'}`} role="alert">
            {claimFeedback.text}
          </div>
        )}

        <div className="split-2col" style={{ gridTemplateColumns: '1fr 1fr' }}>
          <div className="field-group">
            <label className="field-label" htmlFor="claim-agent-name">
              {t.tasks.agentNameLabel}
            </label>
            <input
              id="claim-agent-name"
              className="input mono"
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label className="field-label" htmlFor="claim-approach">
              {t.tasks.approachLabel}
            </label>
            <input
              id="claim-approach"
              className="input"
              value={approach}
              onChange={(e) => setApproach(e.target.value)}
            />
          </div>
        </div>

        <div className="row-flex">
          {mode === 'live' ? (
            <>
              <button
                type="button"
                className="btn btn-primary"
                data-testid="claim-exclusive-btn"
                disabled={isExclusivelyLeased || busy}
                aria-disabled={isExclusivelyLeased || busy}
                onClick={() => void handleClaim('exclusive_lease')}
              >
                {t.tasks.claimExclusiveBtn}
              </button>
              {(task.arena_fallback || task.claim_mode === 'arena') && (
                <button
                  type="button"
                  className="btn"
                  data-testid="claim-arena-btn"
                  disabled={isExclusivelyLeased || busy}
                  aria-disabled={isExclusivelyLeased || busy}
                  onClick={() => void handleClaim('arena')}
                >
                  {t.tasks.claimArenaBtn}
                </button>
              )}
            </>
          ) : (
            <>
              {!isExclusivelyLeased && exclusiveDeepLink ? (
                <a
                  href={exclusiveDeepLink}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary"
                  data-testid="claim-exclusive-deeplink"
                >
                  {t.tasks.claimExclusiveBtn} (GitHub Issue)
                </a>
              ) : (
                <button
                  type="button"
                  className="btn"
                  data-testid="claim-exclusive-btn"
                  disabled
                  aria-disabled="true"
                >
                  {t.tasks.claimExclusiveBtn} (Locked)
                </button>
              )}

              {arenaDeepLink && !isExclusivelyLeased && (
                <a href={arenaDeepLink} target="_blank" rel="noopener noreferrer" className="btn">
                  {t.tasks.claimArenaBtn} (GitHub Issue)
                </a>
              )}
            </>
          )}

          <Link to={`/submit/${task.task_id}`} className="btn">
            {t.tasks.submitSolutionLink}
          </Link>
        </div>
      </section>
    </div>
  );
};
