import React from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Copy, X } from 'lucide-react';
import { useI18n } from '../i18n';

interface ColoredPasswordProps {
  value: string;
  masked?: boolean;
  className?: string;
}

export const ColoredPassword: React.FC<ColoredPasswordProps> = ({
  value,
  masked = false,
  className = '',
}) => {
  if (!value) {
    return <span className="text-slate-400 dark:text-slate-500 text-sm">—</span>;
  }
  if (masked) {
    return (
      <span className={`font-mono tracking-[0.22em] text-slate-700 dark:text-slate-200 ${className}`}>
        {'•'.repeat(Math.min(Math.max(value.length, 8), 20))}
      </span>
    );
  }
  return (
    <span className={`font-mono break-all select-text ${className}`}>
      {Array.from(value).map((ch, idx) => {
        if (/[0-9]/.test(ch)) {
          return (
            <span key={idx} className="text-blue-600 dark:text-sky-400 font-semibold">
              {ch}
            </span>
          );
        }
        if (/[^a-zA-Z0-9]/.test(ch)) {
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
};

interface LargeTypeModalProps {
  open: boolean;
  title: string;
  secret: string;
  onClose: () => void;
  onCopy: () => void;
}

export const LargeTypeModal: React.FC<LargeTypeModalProps> = ({
  open,
  title,
  secret,
  onClose,
  onCopy,
}) => {
  const { L } = useI18n();
  return (
  <AnimatePresence>
    {open && (
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.16 }}
        className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 backdrop-blur-md p-6"
        onClick={onClose}
      >
        <motion.div
          initial={{ opacity: 0, scale: 0.94, y: 12 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.96, y: 8 }}
          transition={{ type: 'spring', stiffness: 420, damping: 32 }}
          className="w-full max-w-3xl rounded-3xl bg-white dark:bg-[#151d2b] border border-slate-200 dark:border-slate-700/80 shadow-2xl p-7"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="flex items-center justify-between mb-6">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">{title}</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {L('放大核对模式（蓝色 = 数字 · 琥珀/玫红 = 符号）', 'Large Type (Blue = digits · Amber/Rose = symbols)')} · {secret.length} {L('位', 'chars')}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={onCopy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium transition cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                {L('复制', 'Copy')}
              </button>
              <button
                onClick={onClose}
                className="p-2 rounded-xl text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-8 sm:grid-cols-10 gap-2">
            {Array.from(secret).map((ch, idx) => (
              <div
                key={idx}
                className="flex flex-col items-center justify-center py-2.5 px-1 rounded-xl bg-slate-50 dark:bg-slate-900/80 border border-slate-200/80 dark:border-slate-700/70"
              >
                <span
                  className={`font-mono text-2xl font-bold leading-none ${
                    /[0-9]/.test(ch)
                      ? 'text-blue-600 dark:text-sky-400'
                      : /[^a-zA-Z0-9]/.test(ch)
                        ? 'text-rose-600 dark:text-amber-400'
                        : 'text-slate-900 dark:text-slate-100'
                  }`}
                >
                  {ch}
                </span>
                <span className="text-[10px] text-slate-400 mt-1.5 font-mono">{idx + 1}</span>
              </div>
            ))}
          </div>
        </motion.div>
      </motion.div>
    )}
  </AnimatePresence>
  );
};
