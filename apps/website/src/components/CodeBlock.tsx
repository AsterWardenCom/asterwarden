import React, { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import { useI18n } from '../i18n';

interface CodeBlockProps {
  title: string;
  code: string;
  copyText?: string;
}

export const CodeBlock: React.FC<CodeBlockProps> = ({ title, code, copyText }) => {
  const { L } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(copyText ?? code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#070b15] shadow-lg">
      <div className="flex items-center justify-between border-b border-slate-800/90 bg-slate-900/70 px-4 py-2.5">
        <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
          <Terminal className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
          <span className="font-mono">{title}</span>
        </div>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-800/80 px-2.5 py-1 text-[11px] font-semibold text-slate-300 transition hover:border-slate-600 hover:text-white"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" />
              <span className="text-emerald-300">{L('已复制', 'Copied')}</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>{L('复制', 'Copy')}</span>
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-4 text-[13px] leading-relaxed text-slate-200">
        <code>{code}</code>
      </pre>
    </div>
  );
};
