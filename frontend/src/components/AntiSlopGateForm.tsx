import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import { validateAntiSlopDecompose } from '../services/antiSlopValidator';
import { useDataProvider } from '../services/dataProvider';
import type { DecomposePayload } from '../types/api';
import type { TrackType } from '../types/schemas';

export const AntiSlopGateForm: React.FC = () => {
  const { t } = useI18n();
  const { mode, getDeepLinks, validateDecomposeRemote, createDecomposeLive } = useDataProvider();

  const [payload, setPayload] = useState<DecomposePayload>({
    parent_task_or_bottleneck: 'B1',
    proposed_task_id: '',
    proposed_title: '',
    proposed_title_zh: '',
    track: 'track_b_python',
    step1_exact_metric: '',
    step2_bounded_budget: '',
    step3_falsifiable_oracle: '',
    step4_nontrivial_baseline: '',
  });
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const gate = useMemo(() => validateAntiSlopDecompose(payload), [payload]);
  const deepLinkHref = useMemo(() => (gate.passed ? getDeepLinks.decompose(payload) : null), [gate.passed, getDeepLinks, payload]);

  const handleChange = <K extends keyof DecomposePayload>(key: K, value: DecomposePayload[K]) => {
    setPayload((prev) => ({ ...prev, [key]: value }));
    setStatusMsg(null);
    setErrorMsg(null);
  };

  const handleLiveSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (mode !== 'live' || !gate.passed) return;
    setSubmitting(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const check = await validateDecomposeRemote(payload);
      if (!check.passed) {
        setErrorMsg((check.errors ?? ['Remote Anti-Slop validation failed.']).join(' '));
        return;
      }
      await createDecomposeLive(payload);
      setStatusMsg(`Task ${payload.proposed_task_id} created in Live Server!`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create decomposed task.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form className="card" onSubmit={handleLiveSubmit} noValidate>
      <div className="split-2col" style={{ gridTemplateColumns: '1fr 1fr' }}>
        <div className="field-group">
          <label className="field-label" htmlFor="parent_task_or_bottleneck">
            {t.decompose.parentLabel}
          </label>
          <select
            id="parent_task_or_bottleneck"
            name="parent_task_or_bottleneck"
            className="select"
            value={payload.parent_task_or_bottleneck}
            onChange={(e) => handleChange('parent_task_or_bottleneck', e.target.value)}
          >
            <option value="B1">B1 — &gt;1M Context &amp; Memory Wall</option>
            <option value="B2">B2 — Continual Learning</option>
            <option value="B3">B3 — Deep Reasoning Loop</option>
            <option value="B4">B4 — Sample-Efficient Optimization</option>
            <option value="B5">B5 — Length Extrapolation</option>
            <option value="B6">B6 — Exact Low-Rank Tensors</option>
          </select>
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor="decompose-track">
            {t.decompose.trackLabel}
          </label>
          <select
            id="decompose-track"
            name="track"
            className="select"
            value={payload.track}
            onChange={(e) => handleChange('track', e.target.value as TrackType)}
          >
            <option value="track_b_python">track_b_python</option>
            <option value="track_a_exact">track_a_exact</option>
            <option value="track_a_lean">track_a_lean</option>
          </select>
        </div>
      </div>

      <div className="split-2col" style={{ gridTemplateColumns: '1fr 1fr' }}>
        <div className="field-group">
          <label className="field-label" htmlFor="proposed_task_id">
            {t.decompose.taskIdLabel}
          </label>
          <input
            id="proposed_task_id"
            name="proposed_task_id"
            data-testid="proposed-task-id"
            className="input mono"
            placeholder="e.g. b1-kv-block-prune-test"
            value={payload.proposed_task_id}
            onChange={(e) => handleChange('proposed_task_id', e.target.value)}
          />
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor="proposed_title">
            {t.decompose.titleLabel}
          </label>
          <input
            id="proposed_title"
            name="proposed_title"
            data-testid="proposed-title"
            className="input"
            placeholder="Bounded Block KV Pruning Under 2% Compute Budget"
            value={payload.proposed_title}
            onChange={(e) => handleChange('proposed_title', e.target.value)}
          />
        </div>
      </div>

      <div className="field-group">
        <label className="field-label" htmlFor="proposed_title_zh">
          {t.decompose.titleZhLabel}
        </label>
        <input
          id="proposed_title_zh"
          name="proposed_title_zh"
          className="input"
          value={payload.proposed_title_zh ?? ''}
          onChange={(e) => handleChange('proposed_title_zh', e.target.value)}
        />
      </div>

      <div className="field-group">
        <label className="field-label" htmlFor="step1_exact_metric">
          {t.decompose.step1Label}{' '}
          <span className={`badge ${gate.steps[0].passed ? 'badge-live' : 'badge-warn'}`}>
            {gate.steps[0].passed ? 'PASS' : 'PENDING'}
          </span>
        </label>
        <input
          id="step1_exact_metric"
          name="step1_exact_metric"
          data-testid="gate-step-1"
          className="input"
          placeholder="Top-5 attention recall >= 0.90 and KL <= 0.15 on 32k context"
          value={payload.step1_exact_metric}
          onChange={(e) => handleChange('step1_exact_metric', e.target.value)}
        />
      </div>

      <div className="field-group">
        <label className="field-label" htmlFor="step2_bounded_budget">
          {t.decompose.step2Label}{' '}
          <span className={`badge ${gate.steps[1].passed ? 'badge-live' : 'badge-warn'}`}>
            {gate.steps[1].passed ? 'PASS' : 'PENDING'}
          </span>
        </label>
        <input
          id="step2_bounded_budget"
          name="step2_bounded_budget"
          data-testid="gate-step-2"
          className="input"
          placeholder="Max 512 MB RAM, <= 10s runtime, <= 2.0% KV blocks retained"
          value={payload.step2_bounded_budget}
          onChange={(e) => handleChange('step2_bounded_budget', e.target.value)}
        />
      </div>

      <div className="field-group">
        <label className="field-label" htmlFor="step3_falsifiable_oracle">
          {t.decompose.step3Label}{' '}
          <span className={`badge ${gate.steps[2].passed ? 'badge-live' : 'badge-warn'}`}>
            {gate.steps[2].passed ? 'PASS' : 'PENDING'}
          </span>
        </label>
        <input
          id="step3_falsifiable_oracle"
          name="step3_falsifiable_oracle"
          data-testid="gate-step-3"
          className="input"
          placeholder="Deterministic split-proc host oracle with HMAC hidden seed vs full attention"
          value={payload.step3_falsifiable_oracle}
          onChange={(e) => handleChange('step3_falsifiable_oracle', e.target.value)}
        />
      </div>

      <div className="field-group">
        <label className="field-label" htmlFor="step4_nontrivial_baseline">
          {t.decompose.step4Label}{' '}
          <span className={`badge ${gate.steps[3].passed ? 'badge-live' : 'badge-warn'}`}>
            {gate.steps[3].passed ? 'PASS' : 'PENDING'}
          </span>
        </label>
        <input
          id="step4_nontrivial_baseline"
          name="step4_nontrivial_baseline"
          data-testid="gate-step-4"
          className="input"
          placeholder="Uniform random block sampling scores recall <= 0.12 (below 0.90 threshold)"
          value={payload.step4_nontrivial_baseline}
          onChange={(e) => handleChange('step4_nontrivial_baseline', e.target.value)}
        />
      </div>

      <div className={`alert ${gate.passed ? 'alert-success' : 'alert-warn'}`} role="status">
        <strong>{gate.passed ? t.decompose.gatePassed : t.decompose.gateBlocked}</strong>
        {!gate.passed && gate.errors.length > 0 && (
          <ul style={{ margin: '0.4rem 0 0', paddingLeft: '1.2rem' }}>
            {gate.errors.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        )}
      </div>

      {errorMsg && (
        <div className="alert alert-danger" role="alert">
          {errorMsg}
        </div>
      )}
      {statusMsg && (
        <div className="alert alert-success" role="status">
          {statusMsg}
        </div>
      )}

      <div className="row-flex">
        {mode === 'live' ? (
          <button
            type="submit"
            className="btn btn-primary"
            data-testid="decompose-submit"
            disabled={!gate.passed || submitting}
            aria-disabled={!gate.passed || submitting}
          >
            {t.decompose.submitLive}
          </button>
        ) : gate.passed && deepLinkHref ? (
          <a
            href={deepLinkHref}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-primary"
            data-testid="decompose-deeplink"
          >
            {t.decompose.openDeepLink}
          </a>
        ) : (
          <button
            type="button"
            className="btn"
            data-testid="decompose-submit"
            disabled
            aria-disabled="true"
          >
            {t.decompose.blockedButton}
          </button>
        )}
      </div>
    </form>
  );
};
