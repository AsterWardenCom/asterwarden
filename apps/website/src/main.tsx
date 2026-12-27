import React, { useEffect } from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import { I18nProvider, useI18n } from './i18n';
import { PageId, SiteLayout } from './components/SiteLayout';
import { HomePage } from './pages/HomePage';
import { GuidesPage } from './pages/GuidesPage';
import { SecurityPage } from './pages/SecurityPage';
import {
  DataDeletionPage,
  NotFoundPage,
  PrivacyPage,
  SupportPage,
  TermsPage,
} from './pages/CompliancePages';

const TITLES: Record<PageId, [string, string]> = {
  home: ['Aster Warden — 开源 Rust 密码库 · 兼容 Bitwarden & Vaultwarden', 'Aster Warden — Open-Source Rust Client for Bitwarden & Vaultwarden'],
  features: ['使用指南 — Aster Warden', 'Guides & Usage — Aster Warden'],
  security: ['安全架构 — Aster Warden', 'Security Architecture — Aster Warden'],
  privacy: ['隐私政策 — Aster Warden', 'Privacy Policy — Aster Warden'],
  terms: ['服务条款 — Aster Warden', 'Terms of Service — Aster Warden'],
  'data-deletion': ['账号与数据删除 — Aster Warden', 'Account & Data Deletion — Aster Warden'],
  support: ['帮助与常见问题 — Aster Warden', 'Support & FAQ — Aster Warden'],
  '404': ['页面未找到 — Aster Warden', 'Page Not Found — Aster Warden'],
};

const PageRouter: React.FC<{ page: PageId }> = ({ page }) => {
  const { locale } = useI18n();

  useEffect(() => {
    const [zh, en] = TITLES[page] || TITLES.home;
    document.title = locale === 'zh' ? zh : en;
  }, [locale, page]);

  let content: React.ReactNode;
  switch (page) {
    case 'features':
      content = <GuidesPage />;
      break;
    case 'security':
      content = <SecurityPage />;
      break;
    case 'privacy':
      content = <PrivacyPage />;
      break;
    case 'terms':
      content = <TermsPage />;
      break;
    case 'data-deletion':
      content = <DataDeletionPage />;
      break;
    case 'support':
      content = <SupportPage />;
      break;
    case '404':
      content = <NotFoundPage />;
      break;
    case 'home':
    default:
      content = <HomePage />;
      break;
  }

  return <SiteLayout activePage={page}>{content}</SiteLayout>;
};

const rootEl = document.getElementById('root');
if (rootEl) {
  const pageAttr = (rootEl.getAttribute('data-page') || 'home') as PageId;
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <I18nProvider>
        <PageRouter page={pageAttr} />
      </I18nProvider>
    </React.StrictMode>
  );
}
