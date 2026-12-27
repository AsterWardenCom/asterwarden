import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';

export interface SelectOption {
  value: string;
  label: string;
}

export interface AsterSelectProps {
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  menuClassName?: string;
  ariaLabel?: string;
  compact?: boolean;
}

export const AsterSelect: React.FC<AsterSelectProps> = ({
  value,
  options,
  onChange,
  placeholder,
  disabled = false,
  className = '',
  menuClassName = '',
  ariaLabel,
  compact = false,
}) => {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const [coords, setCoords] = useState<{
    top: number;
    left: number;
    width: number;
    openUp: boolean;
  }>({ top: 0, left: 0, width: 140, openUp: false });

  const selected = options.find((o) => o.value === value);

  const reposition = () => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const estHeight = Math.min(240, options.length * 32 + 12);
    const spaceBelow = window.innerHeight - rect.bottom;
    const openUp = spaceBelow < estHeight + 10 && rect.top > spaceBelow;
    const width = Math.max(rect.width, compact ? 116 : 152);
    const left = Math.min(
      Math.max(8, rect.left),
      Math.max(8, window.innerWidth - width - 8),
    );
    setCoords({
      top: openUp ? Math.max(8, rect.top - 5) : Math.min(window.innerHeight - 8, rect.bottom + 5),
      left,
      width,
      openUp,
    });
  };

  useLayoutEffect(() => {
    if (!open) return;
    reposition();
    const onResize = () => reposition();
    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onResize, true);
    return () => {
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onResize, true);
    };
  }, [open, options.length]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onClick={() => !disabled && setOpen((v) => !v)}
        className={
          className ||
          `inline-flex items-center justify-between gap-1.5 ${
            compact ? 'px-2 py-1 text-[11px] rounded-lg' : 'px-2.5 py-1.5 text-xs rounded-xl'
          } bg-slate-100 dark:bg-slate-800 border border-slate-200/70 dark:border-slate-700/80 hover:border-blue-500/40 font-medium text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/30 transition cursor-pointer disabled:opacity-50`
        }
      >
        <span className="truncate text-left">
          {selected?.label ?? placeholder ?? value}
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 text-slate-400 shrink-0 transition-transform ${
            open ? 'rotate-180 text-blue-500' : ''
          }`}
        />
      </button>

      {open &&
        createPortal(
          <>
            <div
              className="fixed inset-0 z-[9998]"
              onClick={() => setOpen(false)}
            />
            <div
              role="listbox"
              style={{
                position: 'fixed',
                left: coords.left,
                top: coords.top,
                minWidth: coords.width,
                transform: coords.openUp ? 'translateY(-100%)' : undefined,
              }}
              className={`z-[9999] max-h-60 overflow-y-auto aw-scroll rounded-2xl bg-white dark:bg-[#171f2e] border border-slate-200/90 dark:border-slate-700/90 shadow-2xl py-1.5 ${menuClassName}`}
            >
              {options.map((opt) => {
                const isActive = opt.value === value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    onClick={() => {
                      setOpen(false);
                      if (opt.value !== value) onChange(opt.value);
                    }}
                    className={`w-full px-3 py-1.5 flex items-center justify-between gap-2 text-xs transition cursor-pointer text-left ${
                      isActive
                        ? 'bg-[#0A66FF]/10 text-[#0A66FF] dark:text-blue-400 font-semibold'
                        : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <span className="truncate">{opt.label}</span>
                    {isActive && <Check className="w-3.5 h-3.5 text-[#0A66FF] dark:text-blue-400 shrink-0" />}
                  </button>
                );
              })}
            </div>
          </>,
          document.body,
        )}
    </>
  );
};
