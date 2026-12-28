import React, { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { TotpResult, generateTotp } from '../../core/totp';
import { useExtI18n } from '../i18n';

export function TotpCard({
  secret,
  onCopy,
}: {
  secret: string;
  onCopy: (code: string) => void;
}) {
  const { L } = useExtI18n();
  const [totp, setTotp] = useState<TotpResult | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    const tick = async () => {
      const res = await generateTotp(secret);
      if (active) setTotp(res);
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [secret]);

  if (!totp) return null;

  const urgent = totp.remainingSeconds <= 5;
  const warning = totp.remainingSeconds <= 9 && !urgent;
  const strokeColor = urgent ? '#EF4444' : warning ? '#F59E0B' : '#0A66FF';
  const radius = 12;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - totp.progress);

  const handleCopy = () => {
    onCopy(totp.code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="w-full text-left group flex items-center justify-between px-3.5 py-2.5 rounded-xl bg-white dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80 hover:border-blue-400/70 dark:hover:border-blue-500/60 transition cursor-pointer"
    >
      <div>
        <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
          {L('一次性验证码 (TOTP)', 'One-Time Password (TOTP)')}
        </div>
        <div
          className={`mt-0.5 font-mono-code text-xl font-bold tracking-wider ${
            urgent ? 'text-rose-600 dark:text-rose-400' : 'text-slate-900 dark:text-white'
          }`}
        >
          {totp.formatted}
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <div className="relative w-8 h-8 flex items-center justify-center">
          <svg className="w-8 h-8 -rotate-90" viewBox="0 0 32 32">
            <circle
              cx="16"
              cy="16"
              r={radius}
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              className="text-slate-200 dark:text-slate-700"
            />
            <circle
              cx="16"
              cy="16"
              r={radius}
              fill="none"
              stroke={strokeColor}
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              className="transition-all duration-700 ease-linear"
            />
          </svg>
          <span className="absolute text-[10px] font-mono-code font-semibold text-slate-600 dark:text-slate-300">
            {totp.remainingSeconds}
          </span>
        </div>

        <span className="p-1.5 rounded-lg text-slate-400 group-hover:text-blue-600 group-hover:bg-blue-50 dark:group-hover:bg-blue-500/15 transition">
          {copied ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
        </span>
      </div>
    </button>
  );
}

export function TotpRingButton({
  secret,
  onCopy,
  iconOnly = false,
}: {
  secret: string;
  onCopy: (code: string) => void;
  iconOnly?: boolean;
}) {
  const { L } = useExtI18n();
  const [totp, setTotp] = useState<TotpResult | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    const tick = async () => {
      const res = await generateTotp(secret);
      if (active) setTotp(res);
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [secret]);

  if (!totp) return null;

  const urgent = totp.remainingSeconds <= 5;
  const warning = totp.remainingSeconds <= 9 && !urgent;
  const strokeColor = urgent ? '#EF4444' : warning ? '#F59E0B' : '#0A66FF';
  const radius = iconOnly ? 7.5 : 6.5;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - totp.progress);

  if (iconOnly) {
    return (
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          onCopy(totp.code);
          setCopied(true);
          setTimeout(() => setCopied(false), 1300);
        }}
        title={`${L('复制一次性验证码', 'Copy OTP')} (${totp.remainingSeconds}s)`}
        aria-label={L('复制一次性验证码', 'Copy OTP')}
        className="w-7 h-7 shrink-0 inline-flex items-center justify-center rounded-lg bg-white/90 hover:bg-blue-50 dark:bg-slate-800/90 dark:hover:bg-blue-500/20 border border-slate-200/80 dark:border-slate-700/80 transition cursor-pointer"
      >
        {copied ? (
          <Check className="w-3.5 h-3.5 text-emerald-500" />
        ) : (
          <div className="relative w-5 h-5 flex items-center justify-center">
            <svg className="w-5 h-5 -rotate-90" viewBox="0 0 20 20">
              <circle
                cx="10"
                cy="10"
                r={radius}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="text-slate-200 dark:text-slate-700"
              />
              <circle
                cx="10"
                cy="10"
                r={radius}
                fill="none"
                stroke={strokeColor}
                strokeWidth="2"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                className="transition-all duration-700 ease-linear"
              />
            </svg>
            <span
              className={`absolute text-[7.5px] font-mono-code font-bold leading-none ${
                urgent
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-slate-600 dark:text-slate-300'
              }`}
            >
              {totp.remainingSeconds}
            </span>
          </div>
        )}
      </button>
    );
  }

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onCopy(totp.code);
        setCopied(true);
        setTimeout(() => setCopied(false), 1300);
      }}
      title={L('点击复制一次性验证码', 'Copy OTP')}
      className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-lg bg-white/90 hover:bg-blue-50 dark:bg-slate-800/90 dark:hover:bg-blue-500/15 border border-slate-200/80 dark:border-slate-700/80 text-[11px] font-medium text-slate-700 dark:text-slate-200 transition cursor-pointer min-w-0"
    >
      {copied ? (
        <Check className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
      ) : (
        <svg className="w-4 h-4 -rotate-90 shrink-0" viewBox="0 0 18 18">
          <circle
            cx="9"
            cy="9"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            className="text-slate-200 dark:text-slate-700"
          />
          <circle
            cx="9"
            cy="9"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="2"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-all duration-700 ease-linear"
          />
        </svg>
      )}
      <span
        className={`truncate ${
          copied
            ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
            : urgent
              ? 'text-rose-600 dark:text-rose-400'
              : 'text-slate-700 dark:text-slate-200'
        }`}
      >
        {copied ? L('已复制', 'Copied') : L('一次性密码', 'OTP')}
      </span>
    </button>
  );
}

export function TotpMiniPill({ secret, onCopy }: { secret: string; onCopy: (code: string) => void }) {
  const { L } = useExtI18n();
  const [totp, setTotp] = useState<TotpResult | null>(null);

  useEffect(() => {
    let active = true;
    const tick = async () => {
      const res = await generateTotp(secret);
      if (active) setTotp(res);
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [secret]);

  if (!totp) return null;

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onCopy(totp.code);
      }}
      title={L('点击复制 2FA 验证码', 'Copy 2FA code')}
      className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10px] font-mono-code font-semibold bg-blue-50 text-blue-700 hover:bg-blue-100 dark:bg-blue-500/15 dark:text-blue-300 dark:hover:bg-blue-500/25 transition cursor-pointer"
    >
      <span>{totp.formatted}</span>
      <span className="text-[9px] opacity-70">{totp.remainingSeconds}s</span>
    </button>
  );
}
