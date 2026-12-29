import React, { useEffect, useState } from 'react';
import { Minus, Square, Copy, X } from 'lucide-react';
import { useI18n } from '../i18n';

/**
 * Native-style top-right window control buttons (Minimize / Maximize-Restore / Close)
 * rendered on Linux where `titleBarStyle: 'hidden'` hides OS window decorations and
 * Windows' DWM `titleBarOverlay` is unavailable.
 */
export function WindowControls({ disabled = false }: { disabled?: boolean } = {}) {
  const { L } = useI18n();
  const isLinux =
    window.asterwarden?.platform === 'linux' ||
    (typeof window.asterwarden?.platform !== 'string' &&
      typeof navigator !== 'undefined' &&
      /Linux/i.test(navigator.platform || navigator.userAgent));

  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    if (!isLinux) return;
    let active = true;
    void window.asterwarden
      ?.windowIsMaximized?.()
      .then((val) => {
        if (active) setMaximized(Boolean(val));
      })
      .catch(() => {});
    const off = window.asterwarden?.onWindowMaximizedChange?.((val) => {
      if (active) setMaximized(Boolean(val));
    });
    return () => {
      active = false;
      off?.();
    };
  }, [isLinux]);

  if (!isLinux) return null;

  return (
    <div className="ml-auto flex items-center h-full app-no-drag shrink-0">
      <button
        type="button"
        disabled={disabled}
        onClick={() => {
          if (!disabled) void window.asterwarden?.windowMinimize?.();
        }}
        aria-label={L('最小化', 'Minimize')}
        title={L('最小化', 'Minimize')}
        className="h-full w-11 inline-flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-slate-200/80 dark:hover:bg-slate-700/60 transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-transparent"
      >
        <Minus className="w-3.5 h-3.5" />
      </button>
      <button
        type="button"
        disabled={disabled}
        onClick={() => {
          if (!disabled) void window.asterwarden?.windowToggleMaximize?.();
        }}
        aria-label={maximized ? L('向下还原', 'Restore') : L('最大化', 'Maximize')}
        title={maximized ? L('向下还原', 'Restore') : L('最大化', 'Maximize')}
        className="h-full w-11 inline-flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-slate-200/80 dark:hover:bg-slate-700/60 transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-transparent"
      >
        {maximized ? <Copy className="w-3 h-3" /> : <Square className="w-3 h-3" />}
      </button>
      <button
        type="button"
        disabled={disabled}
        onClick={() => {
          if (!disabled) void window.asterwarden?.windowClose?.();
        }}
        aria-label={L('关闭', 'Close')}
        title={L('关闭', 'Close')}
        className="h-full w-11 inline-flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-rose-600 hover:text-white transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-transparent disabled:hover:text-slate-600 dark:disabled:hover:text-slate-300"
      >
        <X className="w-4 h-4" />
      </button>
    </div>
  );
}
