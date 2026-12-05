import React, { useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const SettingsPage: React.FC = () => {
  const { t } = useI18n();
  const { config, effectiveLiveApiUrl, forcedStatic, mode, rebootstrap } = useDataProvider();
  const [urlInput, setUrlInput] = useState(effectiveLiveApiUrl);
  const [forceStatic, setForceStatic] = useState(forcedStatic);
  const [busy, setBusy] = useState(false);

  const handleApply = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await rebootstrap(urlInput, forceStatic);
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async () => {
    setUrlInput('');
    setForceStatic(false);
    setBusy(true);
    try {
      await rebootstrap('', false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>{t.settings.title}</h1>
        <p className="page-subtitle mono">
          Active mode: {mode} · health_timeout_ms: {config.health_timeout_ms}ms
        </p>
      </div>

      <form className="card" onSubmit={handleApply}>
        <div className="field-group">
          <label className="field-label" htmlFor="live-api-url-input">
            {t.settings.liveUrlLabel}
          </label>
          <input
            id="live-api-url-input"
            className="input mono"
            placeholder="http://127.0.0.1:8000"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
          />
        </div>

        <label className="row-flex" style={{ marginBottom: '1rem', cursor: 'pointer' }}>
          <input type="checkbox" checked={forceStatic} onChange={(e) => setForceStatic(e.target.checked)} />
          <span>{t.settings.forceStaticLabel}</span>
        </label>

        <div className="row-flex">
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {t.settings.saveAndReprobe}
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => void handleReset()}>
            {t.settings.resetDefaults}
          </button>
        </div>
      </form>
    </div>
  );
};
