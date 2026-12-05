import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { SafeExternalLink } from '../components/SafeExternalLink';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const LeasesPage: React.FC = () => {
  const { t } = useI18n();
  const { config, mode, snapshot, renewOrReleaseLease } = useDataProvider();
  const [feedback, setFeedback] = useState<string | null>(null);

  const leases = snapshot.leases?.leases ?? [];
  const defaultTtl = snapshot.leases?.default_ttl_hours ?? 24;
  const maxRenewals = snapshot.leases?.max_renewals ?? 3;

  const handleAction = async (leaseId: string, taskId: string, action: 'renew' | 'release', issueNumber: number | null) => {
    try {
      const res = await renewOrReleaseLease(leaseId, taskId, action, issueNumber);
      setFeedback(res.message);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Lease action failed');
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>{t.leases.title}</h1>
        <p className="page-subtitle">
          {t.leases.subtitle} (TTL: {defaultTtl}h, max renewals: {maxRenewals})
        </p>
      </div>

      {feedback && (
        <div className="alert alert-success" role="status">
          {feedback}
        </div>
      )}

      <section className="card" style={{ marginBottom: '1rem' }}>
        <div className="field-label">{t.leases.issueOpsHint}</div>
        <div className="mono" style={{ fontSize: '0.85rem' }}>
          /openrsi-claim &lt;task_id&gt; [--arena] · /openrsi-renew &lt;task_id&gt; · /openrsi-release &lt;task_id&gt;
        </div>
      </section>

      <section className="card">
        {leases.length === 0 ? (
          <p className="page-subtitle">{t.leases.noLeases}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Lease ID</th>
                  <th>Task</th>
                  <th>Claimant</th>
                  <th>Mode</th>
                  <th>Status</th>
                  <th>Expires</th>
                  <th>Renewals</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {leases.map((lease) => (
                  <tr key={lease.lease_id}>
                    <td className="mono">{lease.lease_id}</td>
                    <td className="mono">
                      <Link to={`/tasks/${lease.task_id}`}>{lease.task_id}</Link>
                    </td>
                    <td>
                      <Link to={`/profile/${lease.claimant_id}`}>
                        {lease.claimant_login} (#{lease.claimant_id})
                      </Link>
                    </td>
                    <td className="mono">{lease.mode}</td>
                    <td>
                      <StatusBadge status={lease.status} />
                    </td>
                    <td className="mono">{lease.expires_at}</td>
                    <td className="mono">
                      {lease.renewals}/{maxRenewals}
                    </td>
                    <td>
                      <div className="row-flex">
                        {mode === 'live' ? (
                          <>
                            <button
                              type="button"
                              className="btn"
                              disabled={lease.status !== 'active'}
                              onClick={() =>
                                void handleAction(lease.lease_id, lease.task_id, 'renew', lease.issue_number)
                              }
                            >
                              {t.leases.renew}
                            </button>
                            <button
                              type="button"
                              className="btn btn-danger"
                              disabled={lease.status !== 'active'}
                              onClick={() =>
                                void handleAction(lease.lease_id, lease.task_id, 'release', lease.issue_number)
                              }
                            >
                              {t.leases.release}
                            </button>
                          </>
                        ) : (
                          <>
                            {lease.issue_number && (
                              <SafeExternalLink
                                href={`https://github.com/${config.repo_owner}/${config.repo_name}/issues/${lease.issue_number}#issuecomment-new`}
                                className="btn"
                              >
                                Issue #{lease.issue_number}
                              </SafeExternalLink>
                            )}
                            <button
                              type="button"
                              className="btn"
                              onClick={() =>
                                void handleAction(lease.lease_id, lease.task_id, 'renew', lease.issue_number)
                              }
                            >
                              /openrsi-renew
                            </button>
                            <button
                              type="button"
                              className="btn"
                              onClick={() =>
                                void handleAction(lease.lease_id, lease.task_id, 'release', lease.issue_number)
                              }
                            >
                              /openrsi-release
                            </button>
                          </>
                        )}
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
