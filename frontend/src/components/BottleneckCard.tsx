import React from 'react';
import { Link } from 'react-router-dom';
import { useI18n } from '../i18n/I18nContext';
import type { BottleneckItem } from '../types/schemas';

export const BottleneckCard: React.FC<{ item: BottleneckItem }> = ({ item }) => {
  const { t, pickBi } = useI18n();
  const title = pickBi(item.title, item.title_zh);
  const desc = pickBi(item.description, item.description_zh);
  const pct = Number.isFinite(item.progress_pct) ? Math.max(0, Math.min(100, item.progress_pct)) : 0;

  return (
    <article className={`card ${item.spearhead ? 'card-spearhead' : ''}`} data-testid={`bottleneck-card-${item.id}`}>
      <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.5rem' }}>
        <span className="badge badge-static mono">{item.id}</span>
        {item.spearhead && <span className="badge badge-live">{t.bottlenecks.spearhead}</span>}
      </div>
      <h2 style={{ margin: '0 0 0.4rem', fontSize: '1.12rem' }}>{title}</h2>
      <p style={{ margin: '0 0 0.8rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}>{desc}</p>

      <div style={{ marginBottom: '0.7rem' }}>
        <div className="row-flex" style={{ justifyContent: 'space-between', fontSize: '0.8rem', marginBottom: '0.25rem' }}>
          <span className="kpi-label">{t.bottlenecks.progress}</span>
          <span className="mono">{pct.toFixed(0)}%</span>
        </div>
        <div
          className="progress-track"
          role="progressbar"
          aria-label={`${item.id} ${t.bottlenecks.progress}`}
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
      </div>

      <div style={{ fontSize: '0.83rem', color: 'var(--text-muted)', marginBottom: '0.4rem' }}>
        <strong>{t.bottlenecks.targetMetric}:</strong> <span className="mono">{item.target_metric}</span>
      </div>
      <div style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', marginBottom: '0.7rem' }}>
        <strong>{t.bottlenecks.sotaSummary}:</strong> {item.sota_summary}
      </div>

      <div>
        <div className="kpi-label" style={{ marginBottom: '0.35rem' }}>
          {t.bottlenecks.linkedTasks}
        </div>
        <div className="row-flex">
          {item.task_ids.map((tid) => (
            <Link key={tid} to={`/tasks/${tid}`} className="badge mono">
              {tid}
            </Link>
          ))}
        </div>
      </div>
    </article>
  );
};
