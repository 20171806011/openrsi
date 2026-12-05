import React from 'react';
import { useI18n } from '../i18n/I18nContext';
import type { SseTelemetryEvent } from '../types/api';
import type { RecentSubmission } from '../types/schemas';
import { StatusBadge } from './StatusBadge';
import { UntrustedDataBox } from './UntrustedDataBox';

interface TelemetryStreamProps {
  sseEvents: SseTelemetryEvent[];
  activeSubmissionId: string | null;
  recentSubmissions: RecentSubmission[];
}

export const TelemetryStream: React.FC<TelemetryStreamProps> = ({
  sseEvents,
  activeSubmissionId,
  recentSubmissions,
}) => {
  const { t } = useI18n();

  return (
    <div>
      {activeSubmissionId && (
        <section className="card" style={{ marginBottom: '1rem' }} aria-live="polite">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>
            {t.submit.telemetryTitle}: <span className="mono">{activeSubmissionId}</span>
          </h2>
          {sseEvents.length === 0 ? (
            <p className="page-subtitle">Waiting for SSE events...</p>
          ) : (
            <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
              {sseEvents.map((ev, idx) => (
                <li key={`${ev.timestamp}-${idx}`} style={{ marginBottom: '0.35rem' }}>
                  <span className="badge mono" style={{ marginRight: '0.4rem' }}>
                    {ev.type}
                  </span>
                  <span className="mono" style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                    {ev.timestamp}
                  </span>{' '}
                  <span>{ev.message}</span>
                  {ev.verdict?.sanitized_diagnostics && (
                    <UntrustedDataBox label="Sanitized Verdict Diagnostics" data={ev.verdict.sanitized_diagnostics} />
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      <section className="card">
        <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.dashboard.recentTitle}</h2>
        {recentSubmissions.length === 0 ? (
          <p className="page-subtitle">No submissions recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Submission ID</th>
                  <th>Task</th>
                  <th>Contributor</th>
                  <th>Channel</th>
                  <th>Status / Failure</th>
                  <th>Score</th>
                  <th>Artifact</th>
                  <th>Tier</th>
                </tr>
              </thead>
              <tbody>
                {recentSubmissions.map((s) => (
                  <tr key={s.submission_id}>
                    <td className="mono">{s.submission_id}</td>
                    <td className="mono">{s.task_id}</td>
                    <td>
                      {s.contributor_login} <span className="mono">(#{s.contributor_id})</span>
                    </td>
                    <td className="mono">{s.source_channel}</td>
                    <td>
                      <StatusBadge status={s.passed ? 'passed' : s.failure_code} />
                    </td>
                    <td className="mono">{s.primary_score}</td>
                    <td className="mono">{s.artifact_addr ?? '—'}</td>
                    <td className="mono">{s.sandbox_tier}</td>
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
