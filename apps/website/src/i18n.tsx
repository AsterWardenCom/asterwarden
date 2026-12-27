import React, { createContext, useContext, useEffect, useState } from 'react';

export type Locale = 'en' | 'zh';

const STORAGE_KEY = 'aw_site_locale';

function normalizeLocale(raw?: string | null): Locale | null {
  if (!raw) return null;
  const s = raw.toLowerCase();
  if (s === 'zh' || s.startsWith('zh')) return 'zh';
  if (s === 'en' || s.startsWith('en')) return 'en';
  return null;
}

function resolveInitialLocale(): Locale {
  try {
    const q = normalizeLocale(new URLSearchParams(window.location.search).get('lang'));
    if (q) return q;
  } catch {
    // ignore
  }
  try {
    const saved = normalizeLocale(localStorage.getItem(STORAGE_KEY));
    if (saved) return saved;
  } catch {
    // ignore
  }
  const nav = navigator.language || navigator.languages?.[0] || 'en';
  return normalizeLocale(nav) || 'en';
}

interface I18nCtx {
  locale: Locale;
  setLocale: (loc: Locale) => void;
  L: (zh: string, en: string) => string;
}

const Context = createContext<I18nCtx>({
  locale: 'en',
  setLocale: () => {},
  L: (_zh, en) => en,
});

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocaleState] = useState<Locale>(() => resolveInitialLocale());

  const setLocale = (loc: Locale) => {
    setLocaleState(loc);
    try {
      localStorage.setItem(STORAGE_KEY, loc);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    document.documentElement.lang = locale === 'zh' ? 'zh-CN' : 'en';
  }, [locale]);

  const L = (zh: string, en: string) => (locale === 'zh' ? zh : en);

  return <Context.Provider value={{ locale, setLocale, L }}>{children}</Context.Provider>;
};

export const useI18n = () => useContext(Context);
