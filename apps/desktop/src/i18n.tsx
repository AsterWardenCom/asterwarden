import React, { createContext, useContext } from 'react';
import {
  createTranslator,
  detectSystemLocale,
  type LanguagePreference,
  type ResolvedLocale,
} from '@asterwarden/shared';

export interface DesktopI18nContextValue {
  languagePref: LanguagePreference;
  locale: ResolvedLocale;
  isEn: boolean;
  L: (zh: string, en: string) => string;
  t: ReturnType<typeof createTranslator>['t'];
  localizeError: (raw: unknown) => string;
  setLanguagePref: (pref: LanguagePreference) => Promise<void>;
}

const defaultLocale = detectSystemLocale();
const defaultTr = createTranslator(defaultLocale);

const DesktopI18nContext = createContext<DesktopI18nContextValue>({
  languagePref: 'auto',
  locale: defaultLocale,
  isEn: defaultTr.isEn,
  L: defaultTr.L,
  t: defaultTr.t,
  localizeError: defaultTr.localizeError,
  setLanguagePref: async () => {},
});

export const DesktopI18nProvider: React.FC<{
  languagePref: LanguagePreference;
  locale: ResolvedLocale;
  setLanguagePref: (pref: LanguagePreference) => Promise<void>;
  children: React.ReactNode;
}> = ({ languagePref, locale, setLanguagePref, children }) => {
  const tr = createTranslator(locale);
  return (
    <DesktopI18nContext.Provider
      value={{
        languagePref,
        locale,
        isEn: tr.isEn,
        L: tr.L,
        t: tr.t,
        localizeError: tr.localizeError,
        setLanguagePref,
      }}
    >
      {children}
    </DesktopI18nContext.Provider>
  );
};

export function useI18n() {
  return useContext(DesktopI18nContext);
}
