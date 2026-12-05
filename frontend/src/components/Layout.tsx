import React, { useState } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';
import { AuthModal } from './AuthModal';

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { t, toggleLang } = useI18n();
  const { mode, fallbackReason, user, logout } = useDataProvider();
  const [authOpen, setAuthOpen] = useState(false);

  const navItems: Array<{ to: string; label: string }> = [
    { to: '/', label: t.nav.dashboard },
    { to: '/bottlenecks', label: t.nav.bottlenecks },
    { to: '/dag', label: t.nav.dag },
    { to: '/decompose', label: t.nav.decompose },
    { to: '/tasks', label: t.nav.tasks },
    { to: '/leases', label: t.nav.leases },
    { to: '/submit', label: t.nav.submit },
    { to: '/byoa', label: t.nav.byoa },
    { to: '/leaderboard', label: t.nav.leaderboard },
    { to: '/registry', label: t.nav.registry },
    { to: '/graveyard', label: t.nav.graveyard },
    { to: '/critiques', label: t.nav.critiques },
    { to: '/trajectory', label: t.nav.trajectory },
    { to: '/submissions', label: t.nav.submissions },
    { to: '/ledger', label: t.nav.ledger },
    { to: '/settings', label: t.nav.settings },
  ];

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        {t.app.skipToMain}
      </a>

      <header className="app-header" role="banner">
        <div className="header-top">
          <div className="brand-group">
            <Link to="/" className="brand-logo">
              {t.app.brand}
            </Link>
            <span className="brand-sub">{t.app.tagline}</span>
            <span
              className={`badge ${mode === 'live' ? 'badge-live' : 'badge-static'}`}
              data-testid="mode-badge"
              aria-live="polite"
            >
              {mode === 'live' ? t.app.modeLive : t.app.modeStatic}
            </span>
          </div>

          <div className="header-actions">
            <button
              type="button"
              className="btn"
              data-testid="lang-toggle"
              aria-label={t.app.langAria}
              onClick={toggleLang}
            >
              {t.app.langButton}
            </button>

            {user ? (
              <div className="row-flex">
                <Link to={`/profile/${user.github_id}`} className="badge badge-live mono">
                  {user.github_login} (#{user.github_id})
                </Link>
                {!authOpen && (
                  <button type="button" className="btn" onClick={() => void logout()}>
                    {t.app.signOut}
                  </button>
                )}
              </div>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                data-testid="open-auth"
                onClick={() => setAuthOpen(true)}
              >
                {t.app.signIn}
              </button>
            )}

            {user && (
              <button
                type="button"
                className="btn"
                data-testid="open-auth"
                onClick={() => setAuthOpen(true)}
                aria-label="Auth settings"
              >
                Auth
              </button>
            )}
          </div>
        </div>

        <nav className="primary-nav" aria-label="Primary navigation">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </header>

      <main id="main-content" className="main-content" tabIndex={-1}>
        {fallbackReason && mode === 'github_native' && (
          <div className="alert alert-warn" role="status" aria-live="polite">
            {t.app.fallbackBanner} <span className="mono">({fallbackReason})</span>
          </div>
        )}
        {children}
      </main>

      <footer className="app-footer" role="contentinfo">
        {t.app.footerText}
      </footer>

      <AuthModal open={authOpen} onClose={() => setAuthOpen(false)} />
    </div>
  );
};
