import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AsterSelect } from './AsterSelect';
import { Check, ChevronDown, ChevronUp, Copy, History, Minus, Plus, RefreshCw, ShieldCheck } from 'lucide-react';
import {
  DEFAULT_GENERATOR_OPTIONS,
  PasswordOptions,
  evaluatePasswordStrength,
  generateLocalUsername,
  generateSecret,
} from '../../core/generator';
import { ColoredPassword } from './ColoredPassword';
import { useExtI18n } from '../i18n';

type GenTab = 'password' | 'passphrase' | 'username';
type ExtUsernameType = 'plus' | 'catchall' | 'word';

function SwitchRow({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (val: boolean) => void;
}) {
  return (
    <label className="flex items-center justify-between py-2.5 cursor-pointer select-none">
      <span className="text-xs font-medium text-slate-700 dark:text-slate-200">{label}</span>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative w-9 h-5 rounded-full transition-colors cursor-pointer ${
          checked ? 'bg-[#0A66FF]' : 'bg-slate-300 dark:bg-slate-700'
        }`}
      >
        <span
          className={`absolute top-0.5 left-0.5 w-4 h-4 rounded-full bg-white shadow-xs transition-transform ${
            checked ? 'translate-x-4' : 'translate-x-0'
          }`}
        />
      </button>
    </label>
  );
}

function StepperRow({
  label,
  value,
  min,
  max,
  onChange,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  onChange: (next: number) => void;
}) {
  return (
    <div className="flex items-center justify-between py-2.5">
      <span className="text-xs font-medium text-slate-700 dark:text-slate-200">{label}</span>
      <div className="flex items-center gap-2.5">
        <button
          type="button"
          disabled={value <= min}
          onClick={() => onChange(Math.max(min, value - 1))}
          className="w-7 h-7 rounded-full bg-[#0A66FF] hover:bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 flex items-center justify-center transition cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <span className="w-6 text-center font-mono-code text-xs font-bold text-slate-800 dark:text-slate-100">
          {value}
        </span>
        <button
          type="button"
          disabled={value >= max}
          onClick={() => onChange(Math.min(max, value + 1))}
          className="w-7 h-7 rounded-full bg-[#0A66FF] hover:bg-blue-600 disabled:bg-slate-200 dark:disabled:bg-slate-800 text-white disabled:text-slate-400 flex items-center justify-center transition cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}

export function GeneratorView({
  defaultEmail = '',
  onCopy,
}: {
  defaultEmail?: string;
  onCopy: (val: string, label: string) => void;
}) {
  const { L, t } = useExtI18n();
  const [hashBusy, setHashBusy] = useState(false);
  const [hashError, setHashError] = useState('');
  const [showArgon2, setShowArgon2] = useState(false);
  const [argonMemoryMib, setArgonMemoryMib] = useState(64);
  const [argonIterations, setArgonIterations] = useState(3);
  const [argonParallelism, setArgonParallelism] = useState(1);
  const [argonHashLen, setArgonHashLen] = useState(32);
  const [argonSaltLen, setArgonSaltLen] = useState(16);
  const [argonHash, setArgonHash] = useState('');
  const alive = React.useRef(false);
  useEffect(() => { alive.current = true; return () => {alive.current = false;}; }, []);
  const [tab, setTab] = useState<GenTab>('password');
  const [options, setOptions] = useState<PasswordOptions>(DEFAULT_GENERATOR_OPTIONS);
  const [value, setValue] = useState(() => generateSecret(DEFAULT_GENERATOR_OPTIONS));
  const [history, setHistory] = useState<string[]>([]);

  // Username generator state
  const [userType, setUserType] = useState<ExtUsernameType>('plus');
  const [baseEmail, setBaseEmail] = useState(defaultEmail);
  const [catchallDomain, setCatchallDomain] = useState('');
  const [userCapitalize, setUserCapitalize] = useState(false);
  const [userIncludeNum, setUserIncludeNum] = useState(true);
  const [usernameVal, setUsernameVal] = useState('');
  const [usernameErr, setUsernameErr] = useState<string | null>(null);

  const [copied, setCopied] = useState(false);
  const [spinning, setSpinning] = useState(false);

  const strength = useMemo(
    () =>
      evaluatePasswordStrength(
        value,
        tab === 'passphrase'
          ? {
              mode: 'passphrase',
              wordCount: Math.max(4, Math.min(20, options.wordCount)),
              includeNumber: options.includeNumber,
            }
          : undefined,
      ),
    [value, tab, options.wordCount, options.includeNumber],
  );

  const regeneratePassword = useCallback(
    (nextOpts: PasswordOptions, saveHistory = true) => {
      const next = generateSecret(nextOpts);
      if (saveHistory && value) {
        setHistory((prev) => [value, ...prev.filter((v) => v !== value)].slice(0, 6));
      }
      setValue(next);
    },
    [value],
  );

  const regenerateUsername = useCallback(() => {
    const res = generateLocalUsername({
      mode: userType,
      baseEmail,
      catchallDomain,
      capitalize: userCapitalize,
      includeNumber: userIncludeNum,
    });
    if (res.ok) {
      setUsernameVal(res.value);
      setUsernameErr(null);
    } else {
      setUsernameVal('');
      setUsernameErr(res.error);
    }
  }, [userType, baseEmail, catchallDomain, userCapitalize, userIncludeNum]);

  useEffect(() => {
    if (tab === 'password' || tab === 'passphrase') {
      const nextOpts: PasswordOptions = { ...options, mode: tab };
      setValue(generateSecret(nextOpts));
    }
  }, [tab, options]);

  // Clear stale PHC hash when password or Argon2id parameters change
  useEffect(() => {
    setArgonHash('');
    setHashError('');
  }, [value, argonMemoryMib, argonIterations, argonParallelism, argonHashLen, argonSaltLen]);

  const computeArgon2Hash = async (autoCopy = false) => {
    if (!activeValue || tab === 'username') return;
    setHashBusy(true);
    setHashError('');
    try {
      const result = await makeVerifier(activeValue, {
        memoryKib: argonMemoryMib * 1024,
        iterations: argonIterations,
        parallelism: argonParallelism,
        hashLen: argonHashLen,
        saltLen: argonSaltLen,
      });
      if (alive.current) {
        setArgonHash(result);
        if (autoCopy) onCopy(result, 'Argon2id PHC');
      }
    } catch {
      if (alive.current) setHashError(L('生成失败，请调低内存或迭代参数后重试', 'Generation failed. Try lower memory or iterations.'));
    } finally {
      if (alive.current) setHashBusy(false);
    }
  };

  useEffect(() => {
    if (tab === 'username') {
      regenerateUsername();
    }
  }, [tab, regenerateUsername]);

  const activeValue = tab === 'username' ? usernameVal : value;

  const triggerRegen = () => {
    setSpinning(true);
    setTimeout(() => setSpinning(false), 260);
    if (tab === 'username') {
      regenerateUsername();
    } else {
      regeneratePassword({ ...options, mode: tab }, true);
    }
  };

  const handleCopy = () => {
    if (!activeValue) return;
    onCopy(activeValue, tab === 'username' ? L('用户名', 'Username') : L('生成的密码', 'Password'));
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div className="flex flex-col h-full overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-3 animate-fade-up">
      {/* Unified 3-Mode Segmented Control: 密码 | 密码短语 | 用户名 */}
      <div className="shrink-0 p-1 rounded-xl bg-slate-200/75 dark:bg-slate-800/90 grid grid-cols-3 gap-1">
        {(
          [
            { id: 'password', label: L('密码', 'Password') },
            { id: 'passphrase', label: L('密码短语', 'Passphrase') },
            { id: 'username', label: L('用户名', 'Username') },
          ] as const
        ).map((m) => (
          <button
            key={m.id}
            type="button"
            onClick={() => setTab(m.id)}
            className={`py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer ${
              tab === m.id
                ? 'bg-white dark:bg-slate-700 text-[#0A66FF] dark:text-white shadow-xs'
                : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            {m.label}
          </button>
        ))}
      </div>

      {/* Live Preview Card with inline Refresh & Copy */}
      <div className="shrink-0 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-xs overflow-hidden">
        <div className="px-3.5 py-3 flex items-center gap-2">
          <div className="flex-1 min-w-0">
            {activeValue ? (
              <ColoredPassword value={activeValue} className="text-[15px] leading-relaxed break-all" />
            ) : (
              <span className="text-xs text-slate-400">
                {usernameErr || L('请填写下方条件以生成', 'Fill required fields below')}
              </span>
            )}
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={triggerRegen}
              title={L('重新生成', 'Regenerate')}
              className="w-8 h-8 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 flex items-center justify-center transition cursor-pointer"
            >
              <RefreshCw className={`w-4 h-4 ${spinning ? 'animate-spin text-blue-500' : ''}`} />
            </button>
            <button
              type="button"
              disabled={!activeValue}
              onClick={handleCopy}
              title={copied ? t('copied') : L('复制', 'Copy')}
              className="w-8 h-8 rounded-lg hover:bg-blue-50 dark:hover:bg-blue-500/15 text-[#0A66FF] dark:text-blue-400 disabled:opacity-40 flex items-center justify-center transition cursor-pointer"
            >
              {copied ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {tab !== 'username' && (
          <div className="px-3.5 pb-3 space-y-1.5">
            <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${((strength.score + 1) / 5) * 100}%`,
                  backgroundColor: strength.color,
                }}
              />
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-semibold" style={{ color: strength.color }}>
                {(strength.label === '极强'
                  ? L('极强', 'Excellent')
                  : strength.label === '强'
                    ? L('强', 'Strong')
                    : strength.label === '中等'
                      ? L('中等', 'Fair')
                      : strength.label === '弱' || strength.label === '较弱' || strength.label === '弱密码'
                        ? L('弱密码', 'Weak')
                        : strength.label === '极弱'
                          ? L('极弱', 'Very Weak')
                          : strength.label === '空' || strength.label === '空密码'
                            ? L('空密码', 'Empty')
                            : strength.label)}{' '}
                · {strength.entropyBits} bits
              </span>
              <span className="text-slate-400">
                {strength.crackTime === '瞬间'
                  ? L('瞬间', 'Instant')
                  : strength.crackTime === '数秒内'
                    ? L('数秒内', 'Seconds')
                    : strength.crackTime === '数小时'
                      ? L('数小时', 'Hours')
                      : strength.crackTime === '数月'
                        ? L('数月', 'Months')
                        : strength.crackTime === '数百年'
                          ? L('数百年', 'Centuries')
                          : strength.crackTime === '数百万年+'
                            ? L('数百万年+', 'Millions of years+')
                            : strength.crackTime}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Mode Controls Card */}
      <div className="shrink-0 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 px-3.5 py-1.5 divide-y divide-slate-100 dark:divide-slate-800/80">
        {tab === 'password' && (
          <>
            <div className="py-2.5 flex items-center gap-3">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-200 shrink-0">
                {L('长度', 'Length')}
              </span>
              <input
                type="range"
                min={5}
                max={64}
                value={options.length}
                onChange={(e) => setOptions((o) => ({ ...o, length: Number(e.target.value) }))}
                className="flex-1 accent-[#0A66FF] cursor-pointer"
              />
              <span className="w-7 text-right font-mono-code text-xs font-bold text-slate-700 dark:text-slate-200">
                {options.length}
              </span>
            </div>
            <SwitchRow
              label="A-Z"
              checked={options.uppercase}
              onChange={(uppercase) => setOptions((o) => ({ ...o, uppercase }))}
            />
            <SwitchRow
              label="a-z"
              checked={options.lowercase}
              onChange={(lowercase) => setOptions((o) => ({ ...o, lowercase }))}
            />
            <SwitchRow
              label="0-9"
              checked={options.numbers}
              onChange={(numbers) => setOptions((o) => ({ ...o, numbers }))}
            />
            <SwitchRow
              label="!@#$%^&*"
              checked={options.symbols}
              onChange={(symbols) => setOptions((o) => ({ ...o, symbols }))}
            />
            <StepperRow
              label={L('数字最少个数', 'Min numbers')}
              value={options.minNumbers ?? 1}
              min={1}
              max={9}
              onChange={(minNumbers) => setOptions((o) => ({ ...o, minNumbers }))}
            />
            <StepperRow
              label={L('特殊字符最少个数', 'Min symbols')}
              value={options.minSymbols ?? 1}
              min={1}
              max={9}
              onChange={(minSymbols) => setOptions((o) => ({ ...o, minSymbols }))}
            />
            <SwitchRow
              label={L('避免易混淆的字符', 'Avoid ambiguous chars')}
              checked={options.avoidAmbiguous}
              onChange={(avoidAmbiguous) => setOptions((o) => ({ ...o, avoidAmbiguous }))}
            />
          </>
        )}

        {tab === 'passphrase' && (
          <>
            <StepperRow
              label={L('单词个数', 'Number of words')}
              value={options.wordCount}
              min={4}
              max={20}
              onChange={(wordCount) => setOptions((o) => ({ ...o, wordCount }))}
            />
            <div className="py-2.5 flex items-center justify-between gap-3">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-200">
                {L('单词分隔符', 'Word separator')}
              </span>
              <input
                type="text"
                maxLength={1}
                value={options.separator}
                onChange={(e) => setOptions((o) => ({ ...o, separator: e.target.value }))}
                className="w-14 px-2 py-1 text-center font-mono-code text-xs rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
            </div>
            <SwitchRow
              label={L('首字母大写', 'Capitalize')}
              checked={options.capitalize}
              onChange={(capitalize) => setOptions((o) => ({ ...o, capitalize }))}
            />
            <SwitchRow
              label={L('包含数字', 'Include number')}
              checked={options.includeNumber}
              onChange={(includeNumber) => setOptions((o) => ({ ...o, includeNumber }))}
            />
          </>
        )}

        {tab === 'username' && (
          <>
            <div className="py-2.5 flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-200 shrink-0">
                {L('用户名类型', 'Username type')}
              </span>
              <AsterSelect
                value={userType}
                onChange={(v) => setUserType(v as ExtUsernameType)}
                options={[
                  { value: 'plus', label: L('附加地址电子邮箱', 'Plus-addressed email') },
                  { value: 'catchall', label: L('全收电子邮箱', 'Catch-all email') },
                  { value: 'word', label: L('随机词', 'Random word') },
                ]}
              />
            </div>

            {userType === 'plus' && (
              <div className="py-2.5 space-y-1">
                <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {L('电子邮箱（必填）', 'Email (required)')}
                </label>
                <input
                  type="email"
                  value={baseEmail}
                  onChange={(e) => setBaseEmail(e.target.value)}
                  placeholder="you@gmail.com"
                  className="w-full px-3 py-2 text-xs rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>
            )}

            {userType === 'catchall' && (
              <div className="py-2.5 space-y-1">
                <label className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {L('域名（必填）', 'Domain (required)')}
                </label>
                <input
                  type="text"
                  value={catchallDomain}
                  onChange={(e) => setCatchallDomain(e.target.value)}
                  placeholder="example.com"
                  className="w-full px-3 py-2 text-xs rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>
            )}

            {userType === 'word' && (
              <>
                <SwitchRow
                  label={L('首字母大写', 'Capitalize')}
                  checked={userCapitalize}
                  onChange={setUserCapitalize}
                />
                <SwitchRow
                  label={L('包含数字', 'Include number')}
                  checked={userIncludeNum}
                  onChange={setUserIncludeNum}
                />
              </>
            )}
          </>
        )}
      </div>

      {/* Visual Argon2id PHC Parameter Configurator */}
      {tab !== 'username' && (
        <div className="shrink-0 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 overflow-hidden">
          <button
            type="button"
            onClick={() => setShowArgon2((v) => !v)}
            className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition cursor-pointer"
          >
            <div className="flex items-center gap-2 min-w-0">
              <ShieldCheck className="w-4 h-4 text-[#0A66FF] shrink-0" />
              <div className="text-left min-w-0">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                  {L('Argon2id PHC 哈希', 'Argon2id PHC Hash')}
                </div>
                <div className="text-[10px] font-mono-code text-slate-400 truncate">
                  m={argonMemoryMib}MiB · t={argonIterations} · p={argonParallelism} · {argonHashLen}B
                </div>
              </div>
            </div>
            {showArgon2 ? (
              <ChevronUp className="w-4 h-4 text-slate-400 shrink-0" />
            ) : (
              <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
            )}
          </button>

          {showArgon2 && (
            <div className="px-3.5 pb-3 pt-1 border-t border-slate-100 dark:border-slate-800/80 space-y-2.5">
              <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                <div className="py-2 flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-200">
                    {L('内存开销 (m)', 'Memory (m)')}
                  </span>
                  <AsterSelect
                    compact
                    value={String(argonMemoryMib)}
                    onChange={(v) => setArgonMemoryMib(Number(v))}
                    className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1 text-xs font-mono-code rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200/70 dark:border-slate-700/80 text-slate-800 dark:text-slate-100 cursor-pointer"
                    options={[
                      { value: '16', label: '16 MiB (16384 KiB)' },
                      { value: '32', label: '32 MiB (32768 KiB)' },
                      { value: '64', label: '64 MiB (OWASP)' },
                      { value: '128', label: '128 MiB' },
                      { value: '256', label: '256 MiB' },
                    ]}
                  />
                </div>
                <StepperRow
                  label={L('迭代次数 (t)', 'Iterations (t)')}
                  value={argonIterations}
                  min={1}
                  max={10}
                  onChange={setArgonIterations}
                />
                <StepperRow
                  label={L('并行度 (p)', 'Parallelism (p)')}
                  value={argonParallelism}
                  min={1}
                  max={8}
                  onChange={setArgonParallelism}
                />
                <div className="py-2 grid grid-cols-2 gap-2">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-medium text-slate-600 dark:text-slate-300">
                      {L('哈希长度', 'Hash Len')}
                    </span>
                    <AsterSelect
                      compact
                      value={String(argonHashLen)}
                      onChange={(v) => setArgonHashLen(Number(v))}
                      className="inline-flex items-center justify-between gap-1 px-2 py-1 text-[11px] font-mono-code rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200/70 dark:border-slate-700/80 text-slate-800 dark:text-slate-100 cursor-pointer"
                      options={[
                        { value: '16', label: '16 B' },
                        { value: '32', label: '32 B' },
                        { value: '64', label: '64 B' },
                      ]}
                    />
                  </div>
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-medium text-slate-600 dark:text-slate-300">
                      {L('盐值长度', 'Salt Len')}
                    </span>
                    <AsterSelect
                      compact
                      value={String(argonSaltLen)}
                      onChange={(v) => setArgonSaltLen(Number(v))}
                      className="inline-flex items-center justify-between gap-1 px-2 py-1 text-[11px] font-mono-code rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200/70 dark:border-slate-700/80 text-slate-800 dark:text-slate-100 cursor-pointer"
                      options={[
                        { value: '16', label: '16 B' },
                        { value: '24', label: '24 B' },
                        { value: '32', label: '32 B' },
                      ]}
                    />
                  </div>
                </div>
              </div>

              {argonHash && (
                <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-900/80 border border-slate-200/80 dark:border-slate-700/70 font-mono-code text-[10.5px] leading-relaxed text-slate-700 dark:text-slate-200 break-all select-all">
                  {argonHash}
                </div>
              )}

              {hashError && (
                <div role="alert" className="text-[11px] text-rose-500">
                  {hashError}
                </div>
              )}

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={hashBusy || !activeValue}
                  onClick={() => void computeArgon2Hash(false)}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-xs font-semibold text-slate-800 dark:text-slate-100 disabled:opacity-50 transition cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${hashBusy ? 'animate-spin text-blue-500' : ''}`} />
                  {hashBusy
                    ? L('计算中…', 'Hashing…')
                    : argonHash
                      ? L('重新加盐', 'Resalt')
                      : L('生成哈希', 'Generate Hash')}
                </button>
                <button
                  type="button"
                  disabled={hashBusy || !activeValue}
                  onClick={() => {
                    if (argonHash) onCopy(argonHash, 'Argon2id PHC');
                    else void computeArgon2Hash(true);
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl bg-[#0A66FF] hover:bg-blue-600 text-xs font-semibold text-white disabled:opacity-50 transition cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {L('复制哈希', 'Copy Hash')}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Session-Only History */}
      {tab !== 'username' && history.length > 0 && (
        <div className="shrink-0 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 p-3">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-500 dark:text-slate-400 mb-2">
            <History className="w-3.5 h-3.5" />
            <span>{L('本次生成历史（关闭即焚）', 'Session History')}</span>
          </div>
          <div className="space-y-1">
            {history.map((h, i) => (
              <button
                key={`${h}-${i}`}
                type="button"
                onClick={() => onCopy(h, L('历史密码', 'Previous Password'))}
                className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-left transition cursor-pointer"
              >
                <span className="font-mono-code text-[11px] text-slate-700 dark:text-slate-300 truncate">
                  {h}
                </span>
                <Copy className="w-3 h-3 text-slate-400 shrink-0" />
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

async function makeVerifier(
  value: string,
  params: {
    memoryKib?: number;
    iterations?: number;
    parallelism?: number;
    hashLen?: number;
    saltLen?: number;
  } = {},
) {
  const { argon2idAsync } = await import('@noble/hashes/argon2');
  const m = Math.max(8192, Math.min(524288, params.memoryKib ?? 65536));
  const t = Math.max(1, Math.min(20, params.iterations ?? 3));
  const p = Math.max(1, Math.min(16, params.parallelism ?? 1));
  const dkLen = Math.max(16, Math.min(64, params.hashLen ?? 32));
  const saltLen = Math.max(16, Math.min(32, params.saltLen ?? 16));
  const salt = crypto.getRandomValues(new Uint8Array(saltLen));
  const data = new TextEncoder().encode(value);
  const b64 = (v: Uint8Array) => btoa(String.fromCharCode(...v)).replace(/=+$/, '');
  try {
    const bytes = await argon2idAsync(data, salt, { m, t, p, dkLen });
    return `$argon2id$v=19$m=${m},t=${t},p=${p}$${b64(salt)}$${b64(bytes)}`;
  } finally {
    data.fill(0);
  }
}
