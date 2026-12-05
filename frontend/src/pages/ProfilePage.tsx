import React from 'react';
import { Link, useParams } from 'react-router-dom';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const ProfilePage: React.FC = () => {
  const { contributorId = '' } = useParams();
  const { t } = useI18n();
  const { snapshot } = useDataProvider();
  const numericId = Number.parseInt(contributorId, 10);

  const artifacts = (snapshot.artifacts?.artifacts ?? []).filter((a) => a.contributor_id === numericId);
  const leaderboard = (snapshot.leaderboard?.entries ?? []).filter((e) => e.contributor_id === numericId);
  const leases = (snapshot.leases?.leases ?? []).filter((l) => l.claimant_id === numericId);
  const submissions = (snapshot.submissions_recent?.submissions ?? []).filter((s) => s.contributor_id === numericId);
  const graveyard = (snapshot.graveyard?.entries ?? []).filter((g) => g.contributor_id === numericId);

  const login =
    artifacts[0]?.contributor_login ??
    leaderboard[0]?.contributor_login ??
    leases[0]?.claimant_login ??
    submissions[0]?.contributor_login ??
    graveyard[0]?.contributor_login ??
    `contributor-${contributorId}`;

  return (
    <div>
      <div className="page-header">
        <h1>
          {t.profile.title}: {login}
        </h1>
        <p className="page-subtitle mono">
          {t.profile.numericId}: {Number.isFinite(numericId) ? numericId : contributorId}
        </p>
      </div>

      <section className="grid-kpis">
        <div className="card">
          <div className="kpi-label">{t.profile.artifacts}</div>
          <div className="kpi-value">{artifacts.length}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.profile.sota}</div>
          <div className="kpi-value">{leaderboard.filter((e) => e.is_sota).length}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.profile.activeLeases}</div>
          <div className="kpi-value">{leases.filter((l) => l.status === 'active').length}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.profile.submissions}</div>
          <div className="kpi-value">{submissions.length}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.profile.graveyard}</div>
          <div className="kpi-value">{graveyard.length}</div>
        </div>
      </section>

      <section className="card" style={{ marginBottom: '1rem' }}>
        <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.profile.artifacts}</h2>
        {artifacts.length === 0 ? (
          <p className="page-subtitle">—</p>
        ) : (
          <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
            {artifacts.map((a) => (
              <li key={a.artifact_addr} className="mono">
                {a.artifact_addr} · <Link to={`/tasks/${a.task_id}`}>{a.task_id}</Link> (score: {a.primary_score})
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.profile.activeLeases}</h2>
        {leases.length === 0 ? (
          <p className="page-subtitle">—</p>
        ) : (
          <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
            {leases.map((l) => (
              <li key={l.lease_id} className="mono">
                <Link to={`/tasks/${l.task_id}`}>{l.task_id}</Link> · {l.mode} · <StatusBadge status={l.status} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
};
