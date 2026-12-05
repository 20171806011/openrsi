import React from 'react';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';
import { synthesizeDualHelixJson } from '../services/dualHelixExport';

export const TrajectoryExportPage: React.FC = () => {
  const { t } = useI18n();
  const { snapshot, exportDualHelix } = useDataProvider();

  const artifacts = snapshot.artifacts?.artifacts ?? [];
  const graveyard = snapshot.graveyard?.entries ?? [];
  const previewJson = synthesizeDualHelixJson({
    artifacts,
    graveyard,
    leaderboard: snapshot.leaderboard ?? null,
  });

  return (
    <div>
      <div className="page-header">
        <h1>{t.trajectory.title}</h1>
        <p className="page-subtitle">{t.trajectory.subtitle}</p>
      </div>

      <section className="grid-kpis" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))' }}>
        <div className="card">
          <div className="kpi-label">{t.trajectory.positiveCount}</div>
          <div className="kpi-value">{artifacts.length}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t.trajectory.negativeCount}</div>
          <div className="kpi-value">{graveyard.length}</div>
        </div>
      </section>

      <section className="card" style={{ marginBottom: '1rem' }}>
        <div className="row-flex">
          <button
            type="button"
            className="btn btn-primary"
            data-testid="export-json"
            onClick={() => void exportDualHelix('json')}
          >
            {t.trajectory.exportJson}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            data-testid="export-markdown"
            onClick={() => void exportDualHelix('markdown')}
          >
            {t.trajectory.exportMarkdown}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            data-testid="export-csv"
            onClick={() => void exportDualHelix('csv')}
          >
            {t.trajectory.exportCsv}
          </button>
        </div>
      </section>

      <section className="card">
        <pre className="untrusted-pre" style={{ maxHeight: '420px', overflow: 'auto' }}>
          {previewJson}
        </pre>
      </section>
    </div>
  );
};
