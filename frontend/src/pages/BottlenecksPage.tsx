import React from 'react';
import { BottleneckCard } from '../components/BottleneckCard';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';

export const BottlenecksPage: React.FC = () => {
  const { t } = useI18n();
  const { snapshot, sliceStatuses } = useDataProvider();

  const items = [...(snapshot.bottlenecks?.bottlenecks ?? [])].sort((a, b) => {
    if (a.spearhead !== b.spearhead) return a.spearhead ? -1 : 1;
    return a.id.localeCompare(b.id);
  });

  return (
    <div>
      <div className="page-header">
        <h1>{t.bottlenecks.title}</h1>
        <p className="page-subtitle">{t.bottlenecks.subtitle}</p>
      </div>

      {!sliceStatuses.bottlenecks.ok && sliceStatuses.bottlenecks.error && (
        <div className="alert alert-warn" role="alert">
          {sliceStatuses.bottlenecks.error}
        </div>
      )}

      <div className="grid-cards">
        {items.map((item) => (
          <BottleneckCard key={item.id} item={item} />
        ))}
      </div>
    </div>
  );
};
