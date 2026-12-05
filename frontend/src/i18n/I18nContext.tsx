import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { en, type I18nDict } from './en';
import { zh } from './zh';

export type Language = 'en' | 'zh';
const LANG_SESSION_KEY = 'openrsi.lang';

interface I18nContextValue {
  lang: Language;
  t: I18nDict;
  toggleLang: () => void;
  setLang: (lang: Language) => void;
  pickBi: (enText: string, zhText?: string | null) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

function loadInitialLang(): Language {
  try {
    const saved = window.sessionStorage.getItem(LANG_SESSION_KEY);
    return saved === 'zh' ? 'zh' : 'en';
  } catch {
    return 'en';
  }
}

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<Language>(loadInitialLang);

  useEffect(() => {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    try {
      window.sessionStorage.setItem(LANG_SESSION_KEY, lang);
    } catch {
      // ignore
    }
  }, [lang]);

  const setLang = useCallback((next: Language) => {
    setLangState(next);
  }, []);

  const toggleLang = useCallback(() => {
    setLangState((prev) => (prev === 'en' ? 'zh' : 'en'));
  }, []);

  const pickBi = useCallback(
    (enText: string, zhText?: string | null) => {
      if (lang === 'zh' && zhText && zhText.trim().length > 0) {
        return zhText;
      }
      return enText;
    },
    [lang]
  );

  const t = lang === 'zh' ? zh : en;

  return <I18nContext.Provider value={{ lang, t, toggleLang, setLang, pickBi }}>{children}</I18nContext.Provider>;
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useI18n must be used within I18nProvider');
  }
  return ctx;
}
