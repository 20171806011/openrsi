import React from 'react';
import { Link } from 'react-router-dom';
import { SafeExternalLink } from '../components/SafeExternalLink';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const RegistryPage: React.FC = () => {
  const { t } = useI18n();
  const { config, snapshot, sliceStatuses } = useDataProvider();
  const artifacts = snapshot.artifacts?.artifacts ?? [];

  return (
    <div>
      <div className="page-header">
        <h1>{t.registry.title}</h1>
        <p className="page-subtitle">{t.registry.subtitle}</p>
      </div>

      {!sliceStatuses.artifacts.ok && sliceStatuses.artifacts.error && (
        <div className="alert alert-warn" role="alert">
          {sliceStatuses.artifacts.error}
        </div>
      )}

      <div className="grid-cards">
        {artifacts.map((art) => {
          const parent = art.parent_addr ?? art.parent_artifact_addr ?? null;
          const githubBlobUrl = `https://github.com/${config.repo_owner}/${config.repo_name}/blob/main/${art.registry_path}`;
          return (
            <article key={art.artifact_addr} className="card">
              <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.5rem' }}>
                <span className="mono" style={{ fontWeight: 700, color: 'var(--accent-primary)' }}>
                  {art.artifact_addr}
                </span>
                <StatusBadge status={art.falsified ? t.registry.falsified : t.registry.verified} />
              </div>

              <div className="mono" style={{ fontSize: '0.84rem', marginBottom: '0.35rem' }}>
                task: <Link to={`/tasks/${art.task_id}`}>{art.task_id}</Link> · score: {art.primary_score}
              </div>
              <div style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', marginBottom: '0.45rem' }}>
                {t.registry.parent}: <span className="mono">{parent ?? t.registry.rootOrigin}</span>
              </div>
              <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '0.6rem' }}>
                Contributor:{' '}
                <Link to={`/profile/${art.contributor_id}`}>
                  {art.contributor_login} (#{art.contributor_id})
                </Link>
              </div>

              <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-muted)', wordBreak: 'break-all', marginBottom: '0.7rem' }}>
                code_sha256: {art.code_sha256.slice(0, 16)}… · spec_sha256: {art.spec_sha256.slice(0, 16)}…
              </div>

              <div className="row-flex">
                <Link
                  to={`/submit/${art.task_id}?parent=${encodeURIComponent(art.artifact_addr)}`}
                  className="btn btn-primary"
                >
                  {t.registry.forkAction}
                </Link>
                <SafeExternalLink href={githubBlobUrl} className="btn">
                  GitHub Registry
                </SafeExternalLink>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
};
