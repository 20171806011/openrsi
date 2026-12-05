import React from 'react';
import { Link } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { UntrustedDataBox } from '../components/UntrustedDataBox';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const GraveyardPage: React.FC = () => {
  const { t } = useI18n();
  const { snapshot, sliceStatuses } = useDataProvider();
  const entries = snapshot.graveyard?.entries ?? [];

  return (
    <div>
      <div className="page-header">
        <h1>{t.graveyard.title}</h1>
        <p className="page-subtitle">{t.graveyard.subtitle}</p>
      </div>

      {!sliceStatuses.graveyard.ok && sliceStatuses.graveyard.error && (
        <div className="alert alert-warn" role="alert">
          {sliceStatuses.graveyard.error}
        </div>
      )}

      {entries.length === 0 ? (
        <div className="card">
          <p className="page-subtitle">{t.graveyard.noEntries}</p>
        </div>
      ) : (
        <div className="grid-cards">
          {entries.map((entry) => (
            <article key={entry.graveyard_id} className="card">
              <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.5rem' }}>
                <span className="mono" style={{ fontWeight: 700 }}>
                  {entry.graveyard_id}
                </span>
                <StatusBadge status={entry.failure_code} />
              </div>

              <div className="mono" style={{ fontSize: '0.84rem', marginBottom: '0.4rem' }}>
                task: <Link to={`/tasks/${entry.task_id}`}>{entry.task_id}</Link>
              </div>
              <div style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>
                contributor: {entry.contributor_login} (#{entry.contributor_id})
              </div>

              <UntrustedDataBox label="Sanitized Summary" data={entry.summary_sanitized} />
              {entry.counterexample_sanitized && (
                <UntrustedDataBox label="Sanitized Counterexample" data={entry.counterexample_sanitized} />
              )}
            </article>
          ))}
        </div>
      )}
    </div>
  );
};
