import React from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import { useExtI18n } from '../i18n';

/**
 * 1Password Signature Syntax-Colored Password Renderer
 * - Letters: primary ink
 * - Digits: sapphire blue
 * - Symbols: rose / amber
 */
export function ColoredPassword({
  value,
  masked = false,
  className = '',
}: {
  value: string;
  masked?: boolean;
  className?: string;
}) {
  const { L } = useExtI18n();

  if (!value) {
    return <span className="text-slate-400 italic text-xs">{L('未设置密码', 'No password set')}</span>;
  }

  if (masked) {
    const dots = '•'.repeat(Math.min(Math.max(value.length, 8), 18));
    return (
      <span className={`font-mono-code tracking-[0.18em] text-slate-700 dark:text-slate-300 ${className}`}>
        {dots}
      </span>
    );
  }

  return (
    <span className={`font-mono-code break-all leading-relaxed ${className}`}>
      {Array.from(value).map((ch, idx) => {
        if (/[0-9]/.test(ch)) {
          return (
            <span key={idx} className="text-blue-600 dark:text-blue-400 font-semibold">
              {ch}
            </span>
          );
        }
        if (/[^a-zA-Z0-9\s]/.test(ch)) {
          return (
            <span key={idx} className="text-rose-600 dark:text-amber-400 font-semibold">
              {ch}
            </span>
          );
        }
        return (
          <span key={idx} className="text-slate-900 dark:text-slate-100">
            {ch}
          </span>
        );
      })}
    </span>
  );
}

/**
 * 1Password-style "Show in Large Type" character-by-character numbered tile overlay
 */
export function LargeTypeModal({
  title,
  value,
  onClose,
}: {
  title: string;
  value: string;
  onClose: () => void;
}) {
  const { L } = useExtI18n();

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 backdrop-blur-xs p-4 animate-fade-up"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[352px] rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-100 dark:border-slate-800">
          <div>
            <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              {L('放大显示 · Large Type', 'Large Type')}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[240px]">
              {title}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:hover:text-slate-200 dark:hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 max-h-[360px] overflow-y-auto aw-scroll">
          <div className="grid grid-cols-6 gap-1.5">
            {Array.from(value).map((ch, idx) => {
              const isDigit = /[0-9]/.test(ch);
              const isSymbol = /[^a-zA-Z0-9\s]/.test(ch);
              const colorClass = isDigit
                ? 'text-blue-600 dark:text-blue-400'
                : isSymbol
                  ? 'text-rose-600 dark:text-amber-400'
                  : 'text-slate-900 dark:text-slate-100';

              return (
                <div
                  key={idx}
                  className="flex flex-col items-center justify-center py-2 rounded-lg bg-slate-50 dark:bg-slate-800/80 border border-slate-200/70 dark:border-slate-700/70"
                >
                  <span className={`font-mono-code text-lg font-bold leading-none ${colorClass}`}>
                    {ch === ' ' ? '␣' : ch}
                  </span>
                  <span className="mt-1 text-[9px] font-mono-code text-slate-400">
                    {idx + 1}
                  </span>
                </div>
              );
            })}
          </div>
          <div className="mt-3 flex items-center justify-center gap-4 text-[10px] text-slate-500 dark:text-slate-400">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-slate-800 dark:bg-slate-200" /> {L('字母', 'Letters')}
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-blue-500" /> {L('数字', 'Numbers')}
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-rose-500 dark:bg-amber-400" /> {L('符号', 'Symbols')}
            </span>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
}
