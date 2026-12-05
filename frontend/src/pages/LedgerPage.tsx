import React, { useState } from 'react';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';
import type { LedgerSliceKey } from '../types/api';

export const LedgerPage: React.FC = () => {
  const { t } = useI18n();
  const { snapshot, sliceStatuses, refreshData, loading } = useDataProvider();
  const [selectedSlice, setSelectedSlice] = useState<LedgerSliceKey>('status');

  const keys = Object.keys(sliceStatuses) as LedgerSliceKey[];
  const selectedData = snapshot[selectedSlice];

  return (
    <div>
      <div className="page-header row-flex" style={{ justifyContent: 'space-between' }}>
        <div>
          <h1>{t.ledger.title}</h1>
          <p className="page-subtitle">{t.ledger.subtitle}</p>
        </div>
        <button type="button" className="btn btn-primary" disabled={loading} onClick={() => void refreshData()}>
          {t.ledger.reloadAll}
        </button>
      </div>

      <div className="grid-cards" style={{ marginBottom: '1.25rem' }}>
        {keys.map((k) => {
          const st = sliceStatuses[k];
          return (
            <button
              key={k}
              type="button"
              className="card"
              style={{
                textAlign: 'left',
                cursor: 'pointer',
                borderColor: selectedSlice === k ? 'var(--accent-primary)' : undefined,
              }}
              onClick={() => setSelectedSlice(k)}
            >
              <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                <span className="mono" style={{ fontWeight: 700 }}>
                  ./data/{k}.json
                </span>
                <StatusBadge status={st.ok ? t.ledger.healthy : t.ledger.failed} />
              </div>
              <div className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                {st.ok ? st.loadedAt : st.error ?? 'Unavailable'}
              </div>
            </button>
          );
        })}
      </div>

      <section className="card">
        <h2 style={{ marginTop: 0, fontSize: '1.05rem' }} className="mono">
          ./data/{selectedSlice}.json
        </h2>
        <pre className="untrusted-pre" style={{ maxHeight: '420px', overflow: 'auto' }}>
          {selectedData ? JSON.stringify(selectedData, null, 2) : `Slice ${selectedSlice} unavailable.`}
        </pre>
      </section>
    </div>
  );
};
