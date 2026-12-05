import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const TasksPage: React.FC = () => {
  const { t, pickBi } = useI18n();
  const { snapshot, sliceStatuses } = useDataProvider();
  const [bottleneckFilter, setBottleneckFilter] = useState('ALL');
  const [trackFilter, setTrackFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState<'crowding_asc' | 'crowding_desc' | 'task_id'>('crowding_asc');

  const tasks = snapshot.tasks?.tasks ?? [];

  const filtered = useMemo(() => {
    return tasks
      .filter((tk) => (bottleneckFilter === 'ALL' ? true : tk.bottleneck_id === bottleneckFilter))
      .filter((tk) => (trackFilter === 'ALL' ? true : tk.track === trackFilter))
      .filter((tk) => (statusFilter === 'ALL' ? true : tk.status === statusFilter))
      .sort((a, b) => {
        if (sortBy === 'crowding_asc') return a.crowding_score - b.crowding_score || a.task_id.localeCompare(b.task_id);
        if (sortBy === 'crowding_desc') return b.crowding_score - a.crowding_score || a.task_id.localeCompare(b.task_id);
        return a.task_id.localeCompare(b.task_id);
      });
  }, [bottleneckFilter, sortBy, statusFilter, tasks, trackFilter]);

  return (
    <div>
      <div className="page-header">
        <h1>{t.tasks.title}</h1>
      </div>

      {!sliceStatuses.tasks.ok && sliceStatuses.tasks.error && (
        <div className="alert alert-danger" role="alert">
          Failed to load tasks ledger: {sliceStatuses.tasks.error}
        </div>
      )}

      <section className="card" style={{ marginBottom: '1rem' }}>
        <div className="row-flex">
          <label className="field-group" style={{ minWidth: '140px', marginBottom: 0 }}>
            <span className="field-label">{t.tasks.filterBottleneck}</span>
            <select
              className="select"
              value={bottleneckFilter}
              onChange={(e) => setBottleneckFilter(e.target.value)}
            >
              <option value="ALL">{t.tasks.all}</option>
              {['B1', 'B2', 'B3', 'B4', 'B5', 'B6'].map((b) => (
                <option key={b} value={b}>
                  {b}
                </option>
              ))}
            </select>
          </label>

          <label className="field-group" style={{ minWidth: '160px', marginBottom: 0 }}>
            <span className="field-label">{t.tasks.filterTrack}</span>
            <select className="select" value={trackFilter} onChange={(e) => setTrackFilter(e.target.value)}>
              <option value="ALL">{t.tasks.all}</option>
              <option value="track_b_python">track_b_python</option>
              <option value="track_a_exact">track_a_exact</option>
              <option value="track_a_lean">track_a_lean</option>
            </select>
          </label>

          <label className="field-group" style={{ minWidth: '150px', marginBottom: 0 }}>
            <span className="field-label">{t.tasks.filterStatus}</span>
            <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="ALL">{t.tasks.all}</option>
              <option value="open">open</option>
              <option value="leased">leased</option>
              <option value="arena">arena</option>
              <option value="solved">solved</option>
            </select>
          </label>

          <label className="field-group" style={{ minWidth: '180px', marginBottom: 0 }}>
            <span className="field-label">{t.tasks.sortBy}</span>
            <select
              className="select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as 'crowding_asc' | 'crowding_desc' | 'task_id')}
            >
              <option value="crowding_asc">{t.tasks.sortCrowdingAsc}</option>
              <option value="crowding_desc">{t.tasks.sortCrowdingDesc}</option>
              <option value="task_id">{t.tasks.sortTaskId}</option>
            </select>
          </label>
        </div>
      </section>

      <div className="grid-cards">
        {filtered.map((task) => (
          <article key={task.task_id} className="card">
            <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.45rem' }}>
              <span className="badge badge-static mono">{task.bottleneck_id}</span>
              <StatusBadge status={task.status} />
            </div>
            <div className="mono" style={{ fontSize: '0.84rem', color: 'var(--accent-primary)', marginBottom: '0.25rem' }}>
              {task.task_id}
            </div>
            <h2 style={{ margin: '0 0 0.4rem', fontSize: '1.05rem' }}>{pickBi(task.title, task.title_zh)}</h2>
            <p style={{ margin: '0 0 0.65rem', color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
              {pickBi(task.description, task.description_zh)}
            </p>
            <div className="row-flex" style={{ justifyContent: 'space-between', fontSize: '0.82rem', marginBottom: '0.75rem' }}>
              <span className="badge mono">{task.track}</span>
              <span className="mono">
                {t.tasks.crowding}: <strong>{task.crowding_score}</strong>
              </span>
            </div>
            <div className="row-flex">
              <Link to={`/tasks/${task.task_id}`} className="btn btn-primary">
                {t.tasks.viewDetails}
              </Link>
              <Link to={`/submit/${task.task_id}`} className="btn">
                {t.nav.submit}
              </Link>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
};
