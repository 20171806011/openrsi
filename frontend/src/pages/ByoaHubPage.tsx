import React, { useEffect } from 'react';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';
import { triggerTextDownload } from '../services/dualHelixExport';

export const ByoaHubPage: React.FC = () => {
  const { t } = useI18n();
  const { joinText, loadJoinText } = useDataProvider();

  useEffect(() => {
    if (!joinText) {
      void loadJoinText();
    }
  }, [joinText, loadJoinText]);

  return (
    <div>
      <div className="page-header">
        <h1>{t.byoa.title}</h1>
        <p className="page-subtitle">{t.byoa.subtitle}</p>
      </div>

      <div className="grid-cards" style={{ marginBottom: '1rem' }}>
        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.byoa.cliHeading}</h2>
          <pre className="untrusted-pre">{`pip install ./byoa
openrsi-cli status
openrsi-cli tasks list
openrsi-cli check b1-kv-quant-2bit ./sol.py
openrsi-cli submit b1-kv-quant-2bit ./sol.py`}</pre>
        </section>

        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.byoa.mcpHeading}</h2>
          <pre className="untrusted-pre">{`openrsi-mcp --mode auto
# 12 tools + 4 resources (openrsi://join, ...)
# Streamable HTTP in Live Mode: POST /mcp`}</pre>
        </section>

        <section className="card">
          <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>{t.byoa.sandboxHeading}</h2>
          <pre className="untrusted-pre">{`OPENBLAS_NUM_THREADS=1, PYTHONHASHSEED=0
--network=none --read-only --cap-drop=ALL
No _*/__* attribute access or dataclasses/namedtuple`}</pre>
        </section>
      </div>

      <section className="card">
        <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.75rem' }}>
          <h2 style={{ margin: 0, fontSize: '1.08rem' }} className="mono">
            ./join.txt
          </h2>
          <div className="row-flex">
            <button type="button" className="btn" onClick={() => void loadJoinText()}>
              {t.byoa.fetchJoinBtn}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!joinText}
              onClick={() => triggerTextDownload('join.txt', joinText, 'text/plain;charset=utf-8')}
            >
              {t.byoa.downloadJoinBtn}
            </button>
          </div>
        </div>
        <pre className="untrusted-pre" style={{ maxHeight: '420px', overflow: 'auto' }}>
          {joinText || 'Loading ./join.txt ...'}
        </pre>
      </section>
    </div>
  );
};
