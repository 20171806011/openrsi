import React from 'react';
import { AntiSlopGateForm } from '../components/AntiSlopGateForm';
import { useI18n } from '../i18n/I18nContext';

export const DecomposePage: React.FC = () => {
  const { t } = useI18n();
  return (
    <div>
      <div className="page-header">
        <h1>{t.decompose.title}</h1>
        <p className="page-subtitle">{t.decompose.subtitle}</p>
      </div>
      <AntiSlopGateForm />
    </div>
  );
};
