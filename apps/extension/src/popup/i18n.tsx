import React, { createContext, useContext } from 'react';
import {
  createTranslator,
  resolveLocale,
  type LanguagePreference,
  type ResolvedLocale,
} from '@asterwarden/shared';

export interface ExtensionI18nContextValue {
  languagePref: LanguagePreference;
  locale: ResolvedLocale;
  isEn: boolean;
  L: (zh: string, en: string) => string;
  t: ReturnType<typeof createTranslator>['t'];
  localizeError: (raw: unknown) => string;
}

const defaultLocale = resolveLocale('auto');
const defaultTr = createTranslator(defaultLocale);

const ExtensionI18nContext = createContext<ExtensionI18nContextValue>({
  languagePref: 'auto',
  locale: defaultLocale,
  isEn: defaultTr.isEn,
  L: defaultTr.L,
  t: defaultTr.t,
  localizeError: defaultTr.localizeError,
});

export const ExtensionI18nProvider: React.FC<{
  languagePref?: LanguagePreference;
  children: React.ReactNode;
}> = ({ languagePref = 'auto', children }) => {
  const locale = resolveLocale(languagePref);
  const tr = createTranslator(locale);
  return (
    <ExtensionI18nContext.Provider
      value={{
        languagePref,
        locale,
        isEn: tr.isEn,
        L: tr.L,
        t: tr.t,
        localizeError: tr.localizeError,
      }}
    >
      {children}
    </ExtensionI18nContext.Provider>
  );
};

export function useExtI18n() {
  return useContext(ExtensionI18nContext);
}
