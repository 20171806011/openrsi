import React from 'react';
import { Link } from 'react-router-dom';
import { useI18n } from '../i18n/I18nContext';

export const NotFoundPage: React.FC = () => {
  const { t } = useI18n();
  return (
    <section className="card">
      <h1>{t.app.notFoundTitle}</h1>
      <p className="page-subtitle" style={{ marginBottom: '1rem' }}>
        {t.app.notFoundDesc}
      </p>
      <Link to="/" className="btn btn-primary">
        {t.app.backHome}
      </Link>
    </section>
  );
};
