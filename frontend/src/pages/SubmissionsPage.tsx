import React from 'react';
import { SafeExternalLink } from '../components/SafeExternalLink';
import { TelemetryStream } from '../components/TelemetryStream';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const SubmissionsPage: React.FC = () => {
  const { t } = useI18n();
  const { mode, snapshot, sseEvents, activeSubmissionId, ghIssues, ghRuns, rateLimit, pollGitHubActivity } =
    useDataProvider();

  return (
    <div>
      <div className="page-header row-flex" style={{ justifyContent: 'space-between' }}>
        <div>
          <h1>{t.submissions.title}</h1>
          <p className="page-subtitle">{t.submissions.subtitle}</p>
        </div>
        {mode === 'github_native' && (
          <button type="button" className="btn" onClick={() => void pollGitHubActivity()} disabled={rateLimit.exhausted}>
            {t.submissions.pollGitHubBtn}
          </button>
        )}
      </div>

      <TelemetryStream
        sseEvents={sseEvents}
        activeSubmissionId={activeSubmissionId}
        recentSubmissions={snapshot.submissions_recent?.submissions ?? []}
      />

      {ghIssues.length > 0 && (
        <section className="card" style={{ marginTop: '1rem' }}>
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.submissions.openIssuesTitle}</h2>
          <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
            {ghIssues.map((iss) => (
              <li key={iss.number}>
                <SafeExternalLink href={iss.html_url}>
                  #{iss.number} {iss.title}
                </SafeExternalLink>{' '}
                <span className="mono">({iss.user_login})</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {ghRuns.length > 0 && (
        <section className="card" style={{ marginTop: '1rem' }}>
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.submissions.workflowRunsTitle}</h2>
          <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
            {ghRuns.map((run) => (
              <li key={run.id}>
                <SafeExternalLink href={run.html_url}>{run.name}</SafeExternalLink> —{' '}
                <span className="mono">{run.conclusion ?? run.status}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
};
