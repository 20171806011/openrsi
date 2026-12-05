import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ParetoChartSvg, type ParetoXMetric } from '../components/ParetoChartSvg';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const LeaderboardPage: React.FC = () => {
  const { t } = useI18n();
  const { snapshot, sliceStatuses } = useDataProvider();
  const [taskFilter, setTaskFilter] = useState('ALL');
  const [xMetric, setXMetric] = useState<ParetoXMetric>('runtime_ms');
  const [sortKey, setSortKey] = useState<'primary_score' | 'runtime_ms' | 'bytes' | 'verified_at'>('primary_score');
  const [selectedAddr, setSelectedAddr] = useState<string | null>(null);

  const entries = snapshot.leaderboard?.entries ?? [];
  const taskIds = useMemo(() => Array.from(new Set(entries.map((e) => e.task_id))), [entries]);

  const visibleEntries = useMemo(() => {
    return entries
      .filter((e) => (taskFilter === 'ALL' ? true : e.task_id === taskFilter))
      .sort((a, b) => {
        if (sortKey === 'primary_score') return b.primary_score - a.primary_score;
        if (sortKey === 'runtime_ms') return a.resource_footprint.runtime_ms - b.resource_footprint.runtime_ms;
        if (sortKey === 'bytes') return (a.resource_footprint.bytes ?? 0) - (b.resource_footprint.bytes ?? 0);
        return b.verified_at.localeCompare(a.verified_at);
      });
  }, [entries, sortKey, taskFilter]);

  return (
    <div>
      <div className="page-header">
        <h1>{t.leaderboard.title}</h1>
        <p className="page-subtitle">{t.leaderboard.subtitle}</p>
      </div>

      {!sliceStatuses.leaderboard.ok && sliceStatuses.leaderboard.error && (
        <div className="alert alert-warn" role="alert">
          {sliceStatuses.leaderboard.error}
        </div>
      )}

      <section className="card" style={{ marginBottom: '1rem' }}>
        <div className="row-flex">
          <label className="field-group" style={{ minWidth: '180px', marginBottom: 0 }}>
            <span className="field-label">{t.leaderboard.taskFilter}</span>
            <select className="select mono" value={taskFilter} onChange={(e) => setTaskFilter(e.target.value)}>
              <option value="ALL">{t.tasks.all}</option>
              {taskIds.map((tid) => (
                <option key={tid} value={tid}>
                  {tid}
                </option>
              ))}
            </select>
          </label>

          <label className="field-group" style={{ minWidth: '160px', marginBottom: 0 }}>
            <span className="field-label">{t.leaderboard.xAxisMetric}</span>
            <select
              className="select mono"
              value={xMetric}
              onChange={(e) => setXMetric(e.target.value as ParetoXMetric)}
            >
              <option value="runtime_ms">runtime_ms</option>
              <option value="bytes">bytes</option>
              <option value="calls">calls</option>
              <option value="steps">steps</option>
            </select>
          </label>

          <label className="field-group" style={{ minWidth: '160px', marginBottom: 0 }}>
            <span className="field-label">{t.leaderboard.sortBy}</span>
            <select
              className="select mono"
              value={sortKey}
              onChange={(e) =>
                setSortKey(e.target.value as 'primary_score' | 'runtime_ms' | 'bytes' | 'verified_at')
              }
            >
              <option value="primary_score">primary_score</option>
              <option value="runtime_ms">runtime_ms</option>
              <option value="bytes">bytes</option>
              <option value="verified_at">verified_at</option>
            </select>
          </label>
        </div>
      </section>

      <section className="card" style={{ marginBottom: '1rem' }}>
        <ParetoChartSvg
          entries={visibleEntries}
          xMetric={xMetric}
          selectedAddr={selectedAddr}
          onSelectEntry={(e) => setSelectedAddr(e.artifact_addr)}
        />
      </section>

      <section className="card">
        {visibleEntries.length === 0 ? (
          <p className="page-subtitle">{t.leaderboard.noEntries}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Artifact</th>
                  <th>Task</th>
                  <th>Contributor</th>
                  <th>Score</th>
                  <th>Runtime (ms)</th>
                  <th>Bytes</th>
                  <th>Badges</th>
                </tr>
              </thead>
              <tbody>
                {visibleEntries.map((entry) => (
                  <tr key={entry.artifact_addr}>
                    <td className="mono">{entry.artifact_addr}</td>
                    <td className="mono">
                      <Link to={`/tasks/${entry.task_id}`}>{entry.task_id}</Link>
                    </td>
                    <td>
                      <Link to={`/profile/${entry.contributor_id}`}>
                        {entry.contributor_login} (#{entry.contributor_id})
                      </Link>
                    </td>
                    <td className="mono">{entry.primary_score}</td>
                    <td className="mono">{entry.resource_footprint.runtime_ms}</td>
                    <td className="mono">{entry.resource_footprint.bytes ?? '—'}</td>
                    <td>
                      <div className="row-flex">
                        {entry.is_sota && <StatusBadge status={t.leaderboard.sotaBadge} />}
                        {entry.is_pareto && <StatusBadge status={t.leaderboard.paretoBadge} />}
                      </div>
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
};
