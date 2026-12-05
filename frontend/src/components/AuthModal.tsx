import React, { useEffect, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import { checkPatInputPreNetwork } from '../security/patGuard';
import { useDataProvider } from '../services/dataProvider';
import type { ChallengeStartResponse, DeviceFlowStartResponse } from '../types/api';
import { SafeExternalLink } from './SafeExternalLink';

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({ open, onClose }) => {
  const { lang, t } = useI18n();
  const { mode, user, authProviders, liveClient, saveClassicPat, logout, refreshLiveMe } =
    useDataProvider();

  const [patInput, setPatInput] = useState('');
  const [tokenExchangeInput, setTokenExchangeInput] = useState('');
  const [challengeLogin, setChallengeLogin] = useState('');
  const [challengeChannel, setChallengeChannel] = useState<'issue' | 'gist'>('issue');
  const [challengeRef, setChallengeRef] = useState('');
  const [challengeState, setChallengeState] = useState<ChallengeStartResponse | null>(null);
  const [deviceState, setDeviceState] = useState<DeviceFlowStartResponse | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'error' | 'success'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose, open]);

  if (!open) return null;

  const handleSavePat = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const pre = checkPatInputPreNetwork(patInput);
    if (pre && !pre.ok) {
      setFeedback({ kind: 'error', text: lang === 'zh' ? pre.messageZh : pre.message });
      return;
    }
    setBusy(true);
    try {
      const res = await saveClassicPat(patInput);
      if (res.ok) {
        setFeedback({
          kind: 'success',
          text: `${t.auth.authenticatedAs} ${res.session.github_login} (#${res.session.github_id})`,
        });
        setPatInput('');
      } else {
        setFeedback({ kind: 'error', text: lang === 'zh' ? res.messageZh : res.message });
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStartDeviceFlow = async () => {
    if (!liveClient) return;
    setBusy(true);
    setFeedback(null);
    try {
      const started = await liveClient.startDeviceFlow();
      setDeviceState(started);
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Device flow unavailable' });
    } finally {
      setBusy(false);
    }
  };

  const handlePollDeviceFlow = async () => {
    if (!liveClient || !deviceState) return;
    setBusy(true);
    setFeedback(null);
    try {
      const polled = await liveClient.pollDeviceFlow(deviceState.device_code);
      if (polled.user) {
        await refreshLiveMe();
        setDeviceState(null);
        setFeedback({ kind: 'success', text: `${t.auth.authenticatedAs} ${polled.user.github_login}` });
      } else {
        setFeedback({ kind: 'success', text: `Device authorization status: ${polled.status}` });
      }
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Poll failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleTokenExchange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!liveClient || !tokenExchangeInput.trim()) return;
    setBusy(true);
    setFeedback(null);
    try {
      const authed = await liveClient.exchangeGitHubToken(tokenExchangeInput.trim());
      setTokenExchangeInput('');
      await refreshLiveMe();
      setFeedback({ kind: 'success', text: `${t.auth.authenticatedAs} ${authed.github_login} (#${authed.github_id})` });
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Token exchange failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleStartChallenge = async () => {
    if (!liveClient || !challengeLogin.trim()) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await liveClient.startOwnershipChallenge(challengeLogin.trim(), challengeChannel);
      setChallengeState(res);
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Challenge start failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyChallenge = async () => {
    if (!liveClient || !challengeState || !challengeRef.trim()) return;
    setBusy(true);
    setFeedback(null);
    try {
      const authed = await liveClient.verifyOwnershipChallenge(
        challengeState.challenge_id,
        challengeState.channel,
        challengeRef
      );
      await refreshLiveMe();
      setChallengeState(null);
      setFeedback({ kind: 'success', text: `${t.auth.authenticatedAs} ${authed.github_login}` });
    } catch (err) {
      setFeedback({ kind: 'error', text: err instanceof Error ? err.message : 'Challenge verification failed' });
    } finally {
      setBusy(false);
    }
  };

  const a1Configured = authProviders.find((p) => p.tier === 'A1')?.configured ?? false;

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div
        className="modal-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="auth-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.8rem' }}>
          <h2 id="auth-modal-title" style={{ margin: 0, fontSize: '1.2rem' }}>
            {t.auth.modalTitle}
          </h2>
          <button type="button" className="btn" onClick={onClose}>
            {t.auth.close}
          </button>
        </div>

        {user && (
          <div className="alert alert-success row-flex" style={{ justifyContent: 'space-between' }}>
            <span>
              {t.auth.authenticatedAs} <strong>{user.github_login}</strong>{' '}
              <span className="mono">(#{user.github_id})</span>
            </span>
            <button type="button" className="btn btn-danger" onClick={() => void logout()}>
              {t.auth.clearPat}
            </button>
          </div>
        )}

        {feedback && (
          <div className={`alert ${feedback.kind === 'error' ? 'alert-danger' : 'alert-success'}`} role="alert">
            {feedback.text}
          </div>
        )}

        {mode === 'live' && liveClient && (
          <div style={{ marginBottom: '1.25rem' }}>
            <p className="page-subtitle" style={{ marginBottom: '0.75rem' }}>
              {t.auth.liveAuthIntro}
            </p>

            {/* A1 */}
            <section className="card" style={{ marginBottom: '0.75rem' }}>
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '0.98rem' }}>{t.auth.a1Title}</h3>
              {a1Configured ? (
                <a className="btn btn-primary" href={liveClient.getOAuthLoginUrl()}>
                  {t.auth.a1Action}
                </a>
              ) : (
                <span className="badge">{t.auth.unconfigured} (OAuth PKCE)</span>
              )}
            </section>

            {/* A2 */}
            <section className="card" style={{ marginBottom: '0.75rem' }}>
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '0.98rem' }}>{t.auth.a2Title}</h3>
              {!deviceState ? (
                <button type="button" className="btn" disabled={busy} onClick={() => void handleStartDeviceFlow()}>
                  {t.auth.a2Start}
                </button>
              ) : (
                <div>
                  <p style={{ margin: '0.25rem 0' }}>
                    User Code: <strong className="mono">{deviceState.user_code}</strong>{' '}
                    <SafeExternalLink href={deviceState.verification_uri}>
                      {deviceState.verification_uri}
                    </SafeExternalLink>
                  </p>
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handlePollDeviceFlow()}>
                    Poll Device Status
                  </button>
                </div>
              )}
            </section>

            {/* A3 */}
            <section className="card" style={{ marginBottom: '0.75rem' }}>
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '0.98rem' }}>{t.auth.a3Title}</h3>
              <form className="row-flex" onSubmit={handleTokenExchange}>
                <input
                  type="password"
                  className="input"
                  style={{ flex: 1, minWidth: '200px' }}
                  placeholder="ghp_... (exchanged once, discarded server-side)"
                  value={tokenExchangeInput}
                  onChange={(e) => setTokenExchangeInput(e.target.value)}
                />
                <button type="submit" className="btn btn-primary" disabled={busy || !tokenExchangeInput.trim()}>
                  {t.auth.a3Action}
                </button>
              </form>
            </section>

            {/* A4 */}
            <section className="card">
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '0.98rem' }}>{t.auth.a4Title}</h3>
              <div className="row-flex" style={{ marginBottom: '0.5rem' }}>
                <input
                  type="text"
                  className="input"
                  style={{ flex: 1, minWidth: '160px' }}
                  placeholder="github_login"
                  value={challengeLogin}
                  onChange={(e) => setChallengeLogin(e.target.value)}
                />
                <select
                  className="select"
                  style={{ width: '130px' }}
                  value={challengeChannel}
                  onChange={(e) => setChallengeChannel(e.target.value as 'issue' | 'gist')}
                >
                  <option value="issue">Issue</option>
                  <option value="gist">Gist</option>
                </select>
                <button
                  type="button"
                  className="btn"
                  disabled={busy || !challengeLogin.trim()}
                  onClick={() => void handleStartChallenge()}
                >
                  {t.auth.a4Start}
                </button>
              </div>
              {challengeState && (
                <div>
                  <p className="mono" style={{ fontSize: '0.84rem' }}>
                    Nonce: {challengeState.nonce_token}
                  </p>
                  <div className="row-flex">
                    <input
                      type="text"
                      className="input"
                      style={{ flex: 1 }}
                      placeholder={challengeState.channel === 'issue' ? 'Issue number (e.g. 42)' : 'Gist ID'}
                      value={challengeRef}
                      onChange={(e) => setChallengeRef(e.target.value)}
                    />
                    <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleVerifyChallenge()}>
                      {t.auth.a4Verify}
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}

        {/* GitHub-Native Classic PAT (sessionStorage only) */}
        <section className="card">
          <p className="page-subtitle" style={{ marginBottom: '0.75rem' }}>
            {t.auth.staticAuthIntro}
          </p>
          <form onSubmit={handleSavePat}>
            <div className="field-group">
              <label className="field-label" htmlFor="classic-pat-input">
                {t.auth.patLabel}
              </label>
              <input
                id="classic-pat-input"
                type="password"
                data-testid="pat-input"
                className="input mono"
                placeholder={t.auth.patPlaceholder}
                value={patInput}
                onChange={(e) => setPatInput(e.target.value)}
              />
            </div>
            <div className="row-flex">
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {t.auth.savePat}
              </button>
            </div>
          </form>
        </section>
      </div>
    </div>
  );
};
