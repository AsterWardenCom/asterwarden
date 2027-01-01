import React, { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, Download, Github, Globe, Menu, Shield, X } from 'lucide-react';
import { useI18n, WEBSITE_LANGUAGES, type Locale } from '../i18n';

export const GITHUB_REPO_URL = 'https://github.com/AsterWardenCom/asterwarden';
export const GITHUB_ISSUES_URL = 'https://github.com/AsterWardenCom/asterwarden/issues';
export const GITHUB_PULLS_URL = 'https://github.com/AsterWardenCom/asterwarden/pulls';
export const GITHUB_SECURITY_ADVISORIES_URL =
  'https://github.com/AsterWardenCom/asterwarden/security/advisories/new';

export type PageId =
  | 'home'
  | 'features'
  | 'security'
  | 'privacy'
  | 'terms'
  | 'data-deletion'
  | 'support'
  | '404';

export const GitHubSupportLink: React.FC<{
  href?: string;
  labelZh: string;
  labelEn: string;
}> = ({ href = GITHUB_REPO_URL, labelZh, labelEn }) => {
  const { L } = useI18n();
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="text-cyan-400 underline decoration-dotted underline-offset-4 hover:text-cyan-300"
    >
      {L(labelZh, labelEn)}
    </a>
  );
};

export const SiteLayout: React.FC<{
  activePage: PageId;
  children: React.ReactNode;
}> = ({ activePage, children }) => {
  const { locale, setLocale, L } = useI18n();
  const [menuOpen, setMenuOpen] = useState(false);
  const [langOpen, setLangOpen] = useState(false);
  const langRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!langOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (langRef.current && !langRef.current.contains(e.target as Node)) {
        setLangOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setLangOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKey);
    };
  }, [langOpen]);

  const currentLang = WEBSITE_LANGUAGES.find((l) => l.code === locale) || WEBSITE_LANGUAGES[0];

  const navItems: Array<{ id: PageId; href: string; zh: string; en: string }> = [
    { id: 'home', href: '/', zh: '概览', en: 'Overview' },
    { id: 'features', href: '/features/', zh: '使用指南', en: 'Guides' },
    { id: 'security', href: '/security/', zh: '安全架构', en: 'Security' },
    { id: 'privacy', href: '/privacy/', zh: '隐私政策', en: 'Privacy' },
    { id: 'support', href: '/support/', zh: '帮助支持', en: 'Support' },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-[#030509] text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:bg-blue-600 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white"
      >
        {L('跳至正文内容', 'Skip to main content')}
      </a>

      {/* Sticky Glass Header */}
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-[#030509]/85 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-5 sm:px-6">
          <a href="/" className="flex shrink-0 items-center gap-2.5 text-base font-bold tracking-tight text-white">
            <img
              src="/assets/icon.svg"
              alt=""
              width={28}
              height={28}
              className="rounded-lg shadow-[0_0_16px_rgba(37,99,235,0.45)]"
            />
            <span>Aster Warden</span>
          </a>

          {/* Desktop Navigation */}
          <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
            {navItems.map((item) => {
              const active = activePage === item.id;
              return (
                <a
                  key={item.id}
                  href={item.href}
                  className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                    active
                      ? 'bg-blue-500/15 text-blue-300'
                      : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                  }`}
                >
                  {L(item.zh, item.en)}
                </a>
              );
            })}
          </nav>

          {/* Right Controls */}
          <div className="hidden items-center gap-2.5 md:flex">
            <div ref={langRef} className="relative">
              <button
                type="button"
                onClick={() => setLangOpen((v) => !v)}
                aria-haspopup="listbox"
                aria-expanded={langOpen}
                aria-label="Language"
                className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/90 px-2.5 text-xs font-semibold text-slate-200 transition hover:border-slate-700 hover:text-white"
              >
                <Globe className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                <span>{currentLang.short}</span>
                <ChevronDown
                  className={`h-3 w-3 text-slate-400 transition-transform ${langOpen ? 'rotate-180' : ''}`}
                  aria-hidden="true"
                />
              </button>
              {langOpen && (
                <div
                  role="listbox"
                  aria-label="Language"
                  className="absolute right-0 mt-1.5 w-40 rounded-xl border border-slate-800 bg-[#0b1120]/95 p-1 shadow-2xl backdrop-blur-xl"
                >
                  {WEBSITE_LANGUAGES.map((opt) => {
                    const active = opt.code === locale;
                    return (
                      <button
                        key={opt.code}
                        type="button"
                        role="option"
                        aria-selected={active}
                        onClick={() => {
                          setLocale(opt.code as Locale);
                          setLangOpen(false);
                        }}
                        className={`flex w-full cursor-pointer items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs font-medium transition ${
                          active
                            ? 'bg-blue-500/15 text-blue-300'
                            : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                        }`}
                      >
                        <span>{opt.label}</span>
                        {active && <Check className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              aria-label="GitHub"
              title="GitHub · AsterWardenCom/asterwarden"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-800 bg-slate-900/90 text-slate-300 transition hover:border-slate-700 hover:text-white"
            >
              <Github className="h-4 w-4" aria-hidden="true" />
            </a>

            <a
              href={activePage === 'home' ? '#download' : '/#download'}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-1.5 text-sm font-semibold text-white shadow-[0_0_20px_rgba(37,99,235,0.35)] transition hover:bg-blue-500"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{L('下载', 'Download')}</span>
            </a>
          </div>

          {/* Mobile Hamburger */}
          <button
            type="button"
            onClick={() => setMenuOpen((v) => !v)}
            aria-expanded={menuOpen}
            aria-label="Toggle Menu"
            className="inline-flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg border border-slate-800 bg-slate-900 text-slate-200 md:hidden"
          >
            {menuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>

        {/* Mobile Drawer */}
        {menuOpen && (
          <div className="border-t border-slate-800 bg-[#070c18] px-5 py-4 md:hidden">
            <div className="flex flex-col gap-1">
              {navItems.map((item) => (
                <a
                  key={item.id}
                  href={item.href}
                  onClick={() => setMenuOpen(false)}
                  className={`rounded-lg px-3 py-2 text-sm font-medium ${
                    activePage === item.id ? 'bg-blue-500/15 text-blue-300' : 'text-slate-300'
                  }`}
                >
                  {L(item.zh, item.en)}
                </a>
              ))}
            </div>
            <div className="mt-4 space-y-3 border-t border-slate-800 pt-4">
              <div className="grid grid-cols-4 gap-1.5">
                {WEBSITE_LANGUAGES.map((opt) => (
                  <button
                    key={opt.code}
                    type="button"
                    onClick={() => {
                      setLocale(opt.code as Locale);
                      setMenuOpen(false);
                    }}
                    className={`cursor-pointer rounded-lg border px-2 py-1.5 text-xs font-semibold transition ${
                      locale === opt.code
                        ? 'border-blue-500/50 bg-blue-500/15 text-blue-300'
                        : 'border-slate-800 bg-slate-900 text-slate-400'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
              <div className="flex items-center justify-end gap-2">
                <a
                  href={GITHUB_REPO_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={() => setMenuOpen(false)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm font-semibold text-slate-200"
                >
                  <Github className="h-3.5 w-3.5" />
                  GitHub
                </a>
                <a
                  href={activePage === 'home' ? '#download' : '/#download'}
                  onClick={() => setMenuOpen(false)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-1.5 text-sm font-semibold text-white"
                >
                  <Download className="h-3.5 w-3.5" />
                  {L('下载客户端', 'Download')}
                </a>
              </div>
            </div>
          </div>
        )}
      </header>

      <main id="main-content" tabIndex={-1} className="flex-1">
        {children}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 bg-[#03060c] py-10">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-6 px-5 sm:flex-row sm:items-center sm:px-6">
          <div className="flex items-center gap-2.5 text-sm text-slate-400">
            <Shield className="h-4 w-4 text-blue-400" aria-hidden="true" />
            <span>
              &copy; 2026 Aster Warden &middot;{' '}
              {L('开源免费 · 兼容 Bitwarden / Vaultwarden · Rust 安全核心', 'Open Source · Bitwarden & Vaultwarden Compatible · Rust Core')}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm text-slate-400">
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 transition hover:text-white"
            >
              <Github className="h-3.5 w-3.5" aria-hidden="true" />
              <span>GitHub</span>
            </a>
            <a
              href="https://www.producthunt.com/posts/aster-warden?utm_source=badge-featured&utm_medium=badge&utm_campaign=badge-aster-warden"
              target="_blank"
              rel="noopener noreferrer"
              className="transition hover:text-white"
            >
              Product Hunt
            </a>
            <a href="/features/" className="transition hover:text-white">
              {L('使用指南', 'Guides')}
            </a>
            <a href="/security/" className="transition hover:text-white">
              {L('安全架构', 'Security')}
            </a>
            <a href="/privacy/" className="transition hover:text-white">
              {L('隐私政策', 'Privacy')}
            </a>
            <a href="/terms/" className="transition hover:text-white">
              {L('服务条款', 'Terms')}
            </a>
            <a href="/data-deletion/" className="transition hover:text-white">
              {L('数据删除', 'Data Deletion')}
            </a>
            <a href="/support/" className="transition hover:text-white">
              {L('帮助支持', 'Support')}
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
};
