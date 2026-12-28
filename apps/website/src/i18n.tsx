import React, { createContext, useContext, useEffect, useState } from 'react';
import { WEBSITE_TRANSLATIONS, type ExtraLocale } from './i18n-catalog';

export type Locale = 'zh-CN' | 'zh-TW' | 'en' | 'ja' | 'ko' | 'es' | 'fr' | 'de';

export interface WebsiteLanguageOption {
  code: Locale;
  label: string;
  short: string;
}

export const WEBSITE_LANGUAGES: WebsiteLanguageOption[] = [
  { code: 'en', label: 'English', short: 'EN' },
  { code: 'es', label: 'Español', short: 'ES' },
  { code: 'fr', label: 'Français', short: 'FR' },
  { code: 'de', label: 'Deutsch', short: 'DE' },
  { code: 'zh-CN', label: '简体中文', short: '简中' },
  { code: 'zh-TW', label: '繁體中文', short: '繁中' },
  { code: 'ko', label: '한국어', short: '한국어' },
  { code: 'ja', label: '日本語', short: '日本語' },
];

const STORAGE_KEY = 'aw_site_locale';

const S2T_PAIRS =
  '设設备備库庫账賬号號密密锁鎖码碼录錄证證验驗动動同同网網络絡页頁签簽隐隱私私护護权權限限请請输輸入入确確認認删刪导導入入出出选選择擇创創建建编編輯輯复複制製贴貼储儲缓緩存存清清零零开開啟啟关關閉閉风風險險检檢測測问問題題览覽发發送送链鏈接接夹夾组組織織集集合合项項目目类類型型银銀卡卡份份记記笔筆钥鑰短短语語数數据據迁遷移移协協議議端端桌桌面面扩擴展展插插件件浏瀏览覽器器应應用用系系統統语語言言体體简簡繁繁日日韩韓法法德德西西无無限限即即钟鐘时時免免費費源源构構架架离離全全完完兼兼容容自自托托管管服服務務器器';

const S2T_MAP = new Map<string, string>();
for (let i = 0; i + 1 < S2T_PAIRS.length; i += 2) {
  const s = S2T_PAIRS[i];
  const t = S2T_PAIRS[i + 1];
  if (s !== t) S2T_MAP.set(s, t);
}

function fallbackZhTW(zh: string): string {
  let out = '';
  for (const ch of zh) {
    out += S2T_MAP.get(ch) ?? ch;
  }
  return out;
}

function normalizeLocale(raw?: string | null): Locale | null {
  if (!raw) return null;
  const s = raw.trim().toLowerCase().replace(/_/g, '-');
  if (!s) return null;
  if (s === 'zh-tw' || s === 'zh-hk' || s === 'zh-mo' || s.startsWith('zh-hant')) return 'zh-TW';
  if (s === 'zh' || s === 'zh-cn' || s.startsWith('zh-hans') || s.startsWith('zh')) return 'zh-CN';
  if (s === 'ja' || s.startsWith('ja-')) return 'ja';
  if (s === 'ko' || s.startsWith('ko-')) return 'ko';
  if (s === 'es' || s.startsWith('es-')) return 'es';
  if (s === 'fr' || s.startsWith('fr-')) return 'fr';
  if (s === 'de' || s.startsWith('de-')) return 'de';
  if (s === 'en' || s.startsWith('en-')) return 'en';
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
  const candidates: string[] = [];
  if (typeof navigator !== 'undefined') {
    if (navigator.language) candidates.push(navigator.language);
    if (Array.isArray(navigator.languages)) {
      for (const lang of navigator.languages) {
        if (lang) candidates.push(lang);
      }
    }
  }
  for (const tag of candidates) {
    const matched = normalizeLocale(tag);
    if (matched) return matched;
  }
  return 'en';
}

interface I18nCtx {
  locale: Locale;
  isZh: boolean;
  setLocale: (loc: Locale) => void;
  L: (zh: string, en: string) => string;
}

const Context = createContext<I18nCtx>({
  locale: 'en',
  isZh: false,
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
    document.documentElement.lang = locale;
  }, [locale]);

  const L = (zh: string, en: string): string => {
    if (locale === 'zh-CN') return zh;
    if (locale === 'en') return en;
    const hit =
      WEBSITE_TRANSLATIONS[en]?.[locale as ExtraLocale] ??
      WEBSITE_TRANSLATIONS[zh]?.[locale as ExtraLocale];
    if (hit) return hit;
    if (locale === 'zh-TW') return fallbackZhTW(zh);
    return en;
  };

  const isZh = locale === 'zh-CN' || locale === 'zh-TW';

  return <Context.Provider value={{ locale, isZh, setLocale, L }}>{children}</Context.Provider>;
};

export const useI18n = () => useContext(Context);
