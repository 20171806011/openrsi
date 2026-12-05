import React, { useMemo, useState } from 'react';
import { StatusBadge } from '../components/StatusBadge';
import { UntrustedDataBox } from '../components/UntrustedDataBox';
import { useI18n } from '../i18n/I18nContext';
import { isValidArtifactAddr } from '../security/sanitize';
import { useDataProvider } from '../services/dataProvider';
import type { CritiqueClaimType } from '../types/api';

export const CritiquesPage: React.FC = () => {
  const { t } = useI18n();
  const { mode, critiques, submitCritique, getDeepLinks } = useDataProvider();
  const [targetAddr, setTargetAddr] = useState('');
  const [claimType, setClaimType] = useState<CritiqueClaimType>('counterexample');
  const [evidence, setEvidence] = useState('');
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const targetValid = isValidArtifactAddr(targetAddr);
  const evidenceValid = evidence.trim().length > 0;
  const formValid = targetValid && evidenceValid;
  const showValidationAlert = (targetAddr.trim().length > 0 && !targetValid) || (targetAddr.trim().length > 0 && !evidenceValid);

  const deepLinkHref = useMemo(
    () =>
      formValid
        ? getDeepLinks.critique({
            target_artifact_addr: targetAddr.trim(),
            claim_type: claimType,
            evidence_payload: evidence.trim(),
          })
        : null,
    [claimType, evidence, formValid, getDeepLinks, targetAddr]
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formValid || mode !== 'live') return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await submitCritique({
        target_artifact_addr: targetAddr.trim(),
        claim_type: claimType,
        evidence_payload: evidence.trim(),
      });
      setFeedback({ kind: 'success', text: res.message });
      setEvidence('');
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Critique submission failed' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>{t.critiques.title}</h1>
        <p className="page-subtitle">{t.critiques.subtitle}</p>
      </div>

      <form className="card" style={{ marginBottom: '1.25rem' }} onSubmit={handleSubmit} noValidate>
        <div className="split-2col" style={{ gridTemplateColumns: '1fr 1fr' }}>
          <div className="field-group">
            <label className="field-label" htmlFor="critique-target">
              {t.critiques.targetLabel}
            </label>
            <input
              id="critique-target"
              name="target_artifact_addr"
              data-testid="critique-target"
              className="input mono"
              placeholder="[[rsi:b1-kv-quant-2bit:0001]]"
              value={targetAddr}
              onChange={(e) => setTargetAddr(e.target.value)}
            />
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="critique-claim-type">
              {t.critiques.claimTypeLabel}
            </label>
            <select
              id="critique-claim-type"
              name="claim_type"
              className="select mono"
              value={claimType}
              onChange={(e) => setClaimType(e.target.value as CritiqueClaimType)}
            >
              <option value="counterexample">counterexample</option>
              <option value="budget_violation">budget_violation</option>
              <option value="non_determinism">non_determinism</option>
              <option value="proof_gap">proof_gap</option>
            </select>
          </div>
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor="critique-evidence">
            {t.critiques.evidenceLabel}
          </label>
          <textarea
            id="critique-evidence"
            name="evidence_payload"
            data-testid="critique-evidence"
            rows={5}
            className="textarea textarea-mono"
            value={evidence}
            onChange={(e) => setEvidence(e.target.value)}
          />
        </div>

        {showValidationAlert && (
          <div className="alert alert-warn" role="alert" data-testid="critique-error">
            {t.critiques.invalidTarget}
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
              data-testid="critique-submit"
              disabled={!formValid || busy}
              aria-disabled={!formValid || busy}
            >
              {t.critiques.submitLiveBtn}
            </button>
          ) : formValid && deepLinkHref ? (
            <a
              href={deepLinkHref}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-primary"
              data-testid="critique-deeplink"
            >
              {t.critiques.openDeepLinkBtn}
            </a>
          ) : (
            <button
              type="button"
              className="btn"
              data-testid="critique-submit"
              disabled
              aria-disabled="true"
            >
              {t.critiques.blockedBtn}
            </button>
          )}
        </div>
      </form>

      <section className="card">
        {critiques.length === 0 ? (
          <p className="page-subtitle">{t.critiques.noCritiques}</p>
        ) : (
          <div className="grid-cards">
            {critiques.map((c) => (
              <article key={c.critique_id} className="card">
                <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.4rem' }}>
                  <span className="mono">{c.target_artifact_addr}</span>
                  <StatusBadge status={c.status} />
                </div>
                <div className="mono" style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                  {c.claim_type} · {c.contributor_login} (#{c.contributor_id})
                </div>
                <UntrustedDataBox label="Evidence Payload" data={c.evidence_payload} />
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
