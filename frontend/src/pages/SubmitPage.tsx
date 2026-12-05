import React, { useEffect, useMemo, useState } from 'react';
import { useParams, useSearchParams } from 'react-router-dom';
import { TelemetryStream } from '../components/TelemetryStream';
import { useI18n } from '../i18n/I18nContext';
import { utf8ByteLength } from '../security/sanitize';
import { useDataProvider } from '../services/dataProvider';
import type { TrackType } from '../types/schemas';

export const SubmitPage: React.FC = () => {
  const { taskId: paramTaskId } = useParams();
  const [searchParams] = useSearchParams();
  const { t } = useI18n();
  const { mode, snapshot, patSession, sseEvents, activeSubmissionId, submitSolution, getDeepLinks } = useDataProvider();

  const tasks = snapshot.tasks?.tasks ?? [];
  const defaultTaskId = paramTaskId || tasks[0]?.task_id || 'b1-kv-quant-2bit';

  const [selectedTaskId, setSelectedTaskId] = useState(defaultTaskId);
  const [track, setTrack] = useState<TrackType>('track_b_python');
  const [parentAddr, setParentAddr] = useState(searchParams.get('parent') ?? '');
  const [agentName, setAgentName] = useState('byoa-agent');
  const [code, setCode] = useState('');
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (paramTaskId) {
      setSelectedTaskId(paramTaskId);
    }
  }, [paramTaskId]);

  useEffect(() => {
    const matched = tasks.find((tk) => tk.task_id === selectedTaskId);
    if (matched) {
      setTrack(matched.track);
    }
  }, [selectedTaskId, tasks]);

  const byteSize = useMemo(() => utf8ByteLength(code), [code]);
  const isOversizedForIssue = code.length > 60000 || byteSize > 60000;
  const exceedsEnvelopeMax = byteSize > 262144;

  const submissionDeepLink = useMemo(
    () =>
      code.trim().length > 0 && !isOversizedForIssue
        ? getDeepLinks.submission({
            task_id: selectedTaskId,
            track,
            code,
            parent_artifact_addr: parentAddr.trim() || null,
            agent_name: agentName,
          })
        : null,
    [agentName, code, getDeepLinks, isOversizedForIssue, parentAddr, selectedTaskId, track]
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!code.trim() || exceedsEnvelopeMax) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await submitSolution({
        task_id: selectedTaskId,
        track,
        code,
        parent_artifact_addr: parentAddr.trim() || null,
        agent_name: agentName,
      });
      setFeedback({
        kind: 'success',
        text: `Submitted (${res.submission_id}) · status=${res.status}`,
      });
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Submission failed' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>{t.submit.title}</h1>
        <p className="page-subtitle mono">Task: {selectedTaskId}</p>
      </div>

      <form className="card" style={{ marginBottom: '1.25rem' }} onSubmit={handleSubmit}>
        <div className="split-2col" style={{ gridTemplateColumns: '1fr 1fr' }}>
          <div className="field-group">
            <label className="field-label" htmlFor="submit-task-id">
              {t.submit.taskLabel}
            </label>
            <select
              id="submit-task-id"
              className="select mono"
              value={selectedTaskId}
              onChange={(e) => setSelectedTaskId(e.target.value)}
            >
              {(tasks.length > 0 ? tasks : [{ task_id: defaultTaskId, track }]).map((tk) => (
                <option key={tk.task_id} value={tk.task_id}>
                  {tk.task_id}
                </option>
              ))}
            </select>
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="submit-track">
              {t.submit.trackLabel}
            </label>
            <select
              id="submit-track"
              className="select mono"
              value={track}
              onChange={(e) => setTrack(e.target.value as TrackType)}
            >
              <option value="track_b_python">track_b_python</option>
              <option value="track_a_exact">track_a_exact</option>
              <option value="track_a_lean">track_a_lean</option>
            </select>
          </div>
        </div>

        <div className="split-2col" style={{ gridTemplateColumns: '1fr 1fr' }}>
          <div className="field-group">
            <label className="field-label" htmlFor="submit-parent-addr">
              {t.submit.parentLabel}
            </label>
            <input
              id="submit-parent-addr"
              name="parent_artifact_addr"
              className="input mono"
              placeholder="[[rsi:b1-kv-quant-2bit:0001]]"
              value={parentAddr}
              onChange={(e) => setParentAddr(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label className="field-label" htmlFor="submit-agent-name">
              {t.submit.agentLabel}
            </label>
            <input
              id="submit-agent-name"
              className="input mono"
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
            />
          </div>
        </div>

        <div className="field-group">
          <div className="row-flex" style={{ justifyContent: 'space-between' }}>
            <label className="field-label" htmlFor="submit-code-payload">
              {t.submit.codeLabel}
            </label>
            <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
              {t.submit.sizeCounter}: {byteSize} / 262,144 B
            </span>
          </div>
          <textarea
            id="submit-code-payload"
            name="code_payload"
            rows={12}
            className="textarea textarea-mono"
            placeholder="def compress_keys(keys): ..."
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </div>

        {isOversizedForIssue && (
          <div className="alert alert-warn" role="alert" data-testid="oversized-warning">
            {t.submit.oversizedWarning}
          </div>
        )}

        {feedback && (
          <div className={`alert ${feedback.kind === 'error' ? 'alert-danger' : 'alert-success'}`} role="alert">
            {feedback.text}
          </div>
        )}

        <div className="row-flex">
          {mode === 'live' ? (
            <button
              type="submit"
              className="btn btn-primary"
              disabled={busy || !code.trim() || exceedsEnvelopeMax}
            >
              {t.submit.submitLiveBtn}
            </button>
          ) : (
            <>
              {submissionDeepLink ? (
                <a
                  href={submissionDeepLink}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary"
                >
                  {t.submit.openIssueBtn}
                </a>
              ) : (
                <button type="button" className="btn" disabled aria-disabled="true">
                  {t.submit.openIssueBtn}
                </button>
              )}

              {patSession && (
                <button
                  type="submit"
                  className="btn"
                  disabled={busy || !code.trim() || exceedsEnvelopeMax}
                >
                  {t.submit.submitPatBtn}
                </button>
              )}
            </>
          )}
        </div>
      </form>

      <TelemetryStream
        sseEvents={sseEvents}
        activeSubmissionId={activeSubmissionId}
        recentSubmissions={snapshot.submissions_recent?.submissions ?? []}
      />
    </div>
  );
};
