import { webVaultAddress } from '@asterwarden/shared';
import React, { useEffect, useState } from 'react';
import { AsterSelect } from './AsterSelect';
import {
  AlertCircle,
  ArrowRight,
  Eye,
  EyeOff,
  Fingerprint,
  Globe,
  KeyRound,
  Lock,
  LogOut,
  Mail,
  Server,
  ShieldCheck,
} from 'lucide-react';
import {
  AccountInfo,
  DesktopAccountHint,
  NewDeviceVerificationError,
  ServerConfig,
  ServerPreset,
  StoredAccountSummary,
  TwoFactorProviderType,
  TwoFactorRequiredError,
} from '../../core/types';
import { requestCustomHostPermission } from '../../shared/chrome-client';
import {
  detectOsFromNavigator,
  getDesktopBiometricLabel,
  normalizeRuntimePlatformOs,
  type ExtensionOs,
} from '../../shared/platform';
import { useExtI18n } from '../i18n';
import { AsterLogo } from './BrandIcon';
import { ConfirmDialog } from './ConfirmDialog';

function getTwoFaLabel(
  provider: TwoFactorProviderType,
  L: (zh: string, en: string) => string,
): string | null {
  switch (provider) {
    case TwoFactorProviderType.WebAuthn:
      return L('Passkey / 安全密钥 (WebAuthn)', 'Passkey / Security Key (WebAuthn)');
    case TwoFactorProviderType.Authenticator:
      return L('验证器 App (TOTP)', 'Authenticator App (TOTP)');
    case TwoFactorProviderType.Email:
      return L('邮箱验证码', 'Email Verification Code');
    case TwoFactorProviderType.YubiKey:
      return 'YubiKey OTP';
    case TwoFactorProviderType.Duo:
      return 'Duo Security';
    case TwoFactorProviderType.OrganizationDuo:
      return L('组织 Duo', 'Organization Duo');
    default:
      return null;
  }
}

export function AuthView({
  mode,
  account,
  accounts = [],
  desktopAccount = null,
  pinEnabled = false,
  prefillAccount,
  onCancelAddAccount,
  onStartAddAccount,
  onSwitchAccount,
  onLogin,
  onStartWebAuthn2fa,
  onSendEmail2fa,
  onUnlock,
  onUnlockPin,
  onUnlockWithDesktop,
  onLogout,
}: {
  mode: 'logged_out' | 'locked';
  account: AccountInfo | null;
  accounts?: StoredAccountSummary[];
  desktopAccount?: DesktopAccountHint | null;
  pinEnabled?: boolean;
  prefillAccount?: { email?: string; server?: ServerConfig };
  onCancelAddAccount?: () => void;
  onStartAddAccount?: (prefill?: { email?: string; server?: ServerConfig }) => void;
  onSwitchAccount?: (accountId: string) => Promise<void>;
  onLogin: (params: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
    twoFactor?: { provider: TwoFactorProviderType; token: string; remember?: boolean };
    newDeviceOtp?: string;
  }) => Promise<{
    ok: boolean;
    error?: string;
    challenge?: TwoFactorRequiredError | NewDeviceVerificationError;
  }>;
  onStartWebAuthn2fa: (params: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
    challengeOptions: Record<string, unknown>;
    remember?: boolean;
  }) => Promise<{ ok: boolean; error?: string }>;
  onSendEmail2fa: (params: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
  }) => Promise<{ ok: boolean; error?: string }>;
  onUnlock: (masterPassword: string) => Promise<{ ok: boolean; error?: string }>;
  onUnlockPin?: (pin: string) => Promise<{ ok: boolean; error?: string }>;
  onUnlockWithDesktop?: () => Promise<{ ok: boolean; error?: string }>;
  onLogout: () => Promise<void>;
}) {
  const { L, t, localizeError } = useExtI18n();
  const [preset, setPreset] = useState<ServerPreset>(() => {
    if (prefillAccount?.server?.preset) return prefillAccount.server.preset;
    const saved = localStorage.getItem('aw_ext_last_server_preset');
    return saved === 'eu' || saved === 'custom' ? saved : 'us';
  });
  const [customUrl, setCustomUrl] = useState(
    () => prefillAccount?.server?.baseUrl || localStorage.getItem('aw_ext_last_server_url') || ''
  );
  const updatePreset = (next: ServerPreset) => {
    setPreset(next);
    localStorage.setItem('aw_ext_last_server_preset', next);
  };
  const updateCustomUrl = (next: string) => {
    setCustomUrl(next);
    localStorage.setItem('aw_ext_last_server_url', next);
  };
  const webVault = webVaultAddress(preset, customUrl);
  const [email, setEmail] = useState(prefillAccount?.email || '');
  const [masterPassword, setMasterPassword] = useState('');
  const [pinCode, setPinCode] = useState('');
  const [unlockMode, setUnlockMode] = useState<'pin' | 'password'>(() => {
    const pref = typeof localStorage !== 'undefined' ? localStorage.getItem('aw_ext_unlock_method') : null;
    if (pinEnabled && pref !== 'password') return 'pin';
    return 'password';
  });
  const [detectedOs, setDetectedOs] = useState<ExtensionOs>(() => detectOsFromNavigator());

  useEffect(() => {
    if (!pinEnabled) {
      setUnlockMode('password');
      setPinCode('');
    } else if (typeof localStorage !== 'undefined' && localStorage.getItem('aw_ext_unlock_method') !== 'password') {
      setUnlockMode('pin');
    }
  }, [pinEnabled]);

  useEffect(() => {
    if (typeof chrome !== 'undefined' && chrome.runtime?.getPlatformInfo) {
      chrome.runtime.getPlatformInfo((info) => {
        if (info?.os) {
          setDetectedOs(normalizeRuntimePlatformOs(info.os));
        }
      });
    }
  }, []);

  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setRawError] = useState<string | null>(null);
  const setError = (msg: string | null) => setRawError(msg ? localizeError(msg) : null);

  // 2FA / New Device state
  const [challenge, setChallenge] = useState<
    TwoFactorRequiredError | NewDeviceVerificationError | null
  >(null);
  const [selectedProvider, setSelectedProvider] = useState<TwoFactorProviderType>(
    TwoFactorProviderType.Authenticator
  );
  const [otpCode, setOtpCode] = useState('');
  const [remember2fa, setRemember2fa] = useState(true);
  const [webAuthnStarted, setWebAuthnStarted] = useState(false);
  const [emailSentMsg, setEmailSentMsg] = useState<string | null>(null);
  const [confirmLogout, setConfirmLogout] = useState(false);

  if (mode === 'locked' && account) {
    const usingPin = pinEnabled && unlockMode === 'pin' && Boolean(onUnlockPin);

    const handleUnlockSubmit = async (e: React.FormEvent) => {
      e.preventDefault();
      if (usingPin) {
        if (!pinCode.trim() || !onUnlockPin) return;
        setLoading(true);
        setError(null);
        const res = await onUnlockPin(pinCode.trim());
        setLoading(false);
        if (!res.ok) {
          setError(res.error || L('PIN 码解锁失败', 'PIN unlock failed'));
          if (res.error?.includes('PIN_WIPED')) {
            setUnlockMode('password');
            setPinCode('');
          }
        } else {
          setPinCode('');
          try {
            localStorage.setItem('aw_ext_unlock_method', 'pin');
          } catch {
            // ignore
          }
        }
        return;
      }

      if (!masterPassword) return;
      setLoading(true);
      setError(null);
      const res = await onUnlock(masterPassword);
      setLoading(false);
      if (!res.ok) {
        setError(res.error || L('解锁失败', 'Unlock failed'));
      } else {
        setMasterPassword('');
        try {
          localStorage.setItem('aw_ext_unlock_method', 'password');
        } catch {
          // ignore
        }
      }
    };

    const serverLabel = account.isDemo
      ? L('本地加密演示库', 'Local Encrypted Demo Vault')
      : account.server.preset === 'us'
        ? 'Bitwarden Cloud (US)'
        : account.server.preset === 'eu'
          ? 'Bitwarden Cloud (EU)'
          : account.server.baseUrl || L('自托管服务器', 'Self-Hosted Server');

    const bioLabel = getDesktopBiometricLabel(detectedOs);

    return (
      <div className="flex flex-col h-full justify-between px-6 py-5 bg-gradient-to-br from-slate-50 via-blue-50/35 to-slate-100 dark:from-[#090d14] dark:via-[#0e1523] dark:to-[#090d14]">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AsterLogo size={20} />
            <span className="text-xs font-semibold tracking-tight text-slate-600 dark:text-slate-400">
              Aster Warden
            </span>
          </div>
          {accounts.length > 1 && onSwitchAccount && (
            <AsterSelect
              compact
              value={accounts.find((a) => a.isActive)?.id || ''}
              onChange={(val) => {
                if (val) void onSwitchAccount(val);
              }}
              className="max-w-[168px] inline-flex items-center justify-between gap-1 px-2 py-1 text-[11px] rounded-lg bg-white/90 dark:bg-slate-800/90 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 truncate cursor-pointer"
              options={accounts.map((a) => ({ value: a.id, label: a.email }))}
            />
          )}
        </div>

        {desktopAccount &&
          desktopAccount.email.trim().toLowerCase() !== account.email.trim().toLowerCase() &&
          (() => {
            const matchedLocal = accounts.find(
              (a) => a.email.trim().toLowerCase() === desktopAccount.email.trim().toLowerCase()
            );
            if (matchedLocal && onSwitchAccount) {
              return (
                <button
                  type="button"
                  onClick={() => void onSwitchAccount(matchedLocal.id)}
                  className="mt-2 px-3 py-1.5 rounded-xl bg-blue-500/10 hover:bg-blue-500/15 border border-blue-500/25 text-[11px] text-blue-700 dark:text-blue-300 text-left transition cursor-pointer"
                >
                  {L('桌面端当前账号', 'Desktop active')}: {desktopAccount.email} · {L('点击切换同步', 'Click to switch')}
                </button>
              );
            }
            return onStartAddAccount ? (
              <button
                type="button"
                onClick={() =>
                  onStartAddAccount({
                    email: desktopAccount.email,
                    server: desktopAccount.server,
                  })
                }
                className="mt-2 px-3 py-1.5 rounded-xl bg-blue-500/10 hover:bg-blue-500/15 border border-blue-500/25 text-[11px] text-blue-700 dark:text-blue-300 text-left transition cursor-pointer"
              >
                {L('桌面端当前账号', 'Desktop active')}: {desktopAccount.email} · {L('点击登录添加', 'Click to sign in')}
              </button>
            ) : null;
          })()}

        <div className="flex-1 flex flex-col justify-center py-4 animate-fade-up">
          <div className="flex flex-col items-center text-center mb-5">
            <AsterLogo size={54} className="shadow-lg shadow-blue-600/25 rounded-2xl mb-3" />
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
              {t('welcomeBack')}
            </h1>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate max-w-full px-2">
              {account.email} · {serverLabel}
            </p>
          </div>

          <div className="space-y-3">
            {pinEnabled && onUnlockPin && (
              <div className="grid grid-cols-2 p-1 rounded-xl bg-slate-200/70 dark:bg-slate-800/80 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMode('pin');
                    setError(null);
                  }}
                  className={`py-1.5 rounded-lg transition cursor-pointer ${
                    usingPin
                      ? 'bg-white dark:bg-[#171d29] text-blue-600 dark:text-blue-400 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  {L('PIN 码解锁', 'PIN Unlock')}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMode('password');
                    setError(null);
                  }}
                  className={`py-1.5 rounded-lg transition cursor-pointer ${
                    !usingPin
                      ? 'bg-white dark:bg-[#171d29] text-blue-600 dark:text-blue-400 shadow-2xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  {L('主密码', 'Master Password')}
                </button>
              </div>
            )}

            <form onSubmit={handleUnlockSubmit} className="space-y-2.5">
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoFocus
                  autoComplete="off"
                  value={usingPin ? pinCode : masterPassword}
                  onChange={(e) =>
                    usingPin ? setPinCode(e.target.value) : setMasterPassword(e.target.value)
                  }
                  placeholder={
                    usingPin
                      ? L('输入本地 PIN 码...', 'Enter local PIN...')
                      : t('masterPasswordPlaceholder')
                  }
                  className="w-full pl-10 pr-10 py-2.5 text-sm rounded-xl bg-white dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40 focus:border-blue-500 transition"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>

              {error && (
                <div className="flex items-start gap-2 px-3 py-2 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-600 dark:text-rose-400">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={loading || (usingPin ? !pinCode.trim() : !masterPassword)}
                className="w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 disabled:opacity-50 text-white text-sm font-semibold shadow-md shadow-blue-600/20 transition cursor-pointer"
              >
                {loading ? (
                  <span className="w-4 h-4 border-2 border-white/40 border-t-white rounded-full animate-spin" />
                ) : (
                  <>
                    <Lock className="w-4 h-4" />
                    <span>{usingPin ? L('使用 PIN 解锁', 'Unlock with PIN') : t('unlockVault')}</span>
                  </>
                )}
              </button>
            </form>

            {/* Desktop Biometric Unlock (Windows Hello / Touch ID only; hidden on Linux) */}
            {bioLabel && (
              <button
                type="button"
                disabled={loading}
                onClick={async () => {
                  setLoading(true);
                  setError(null);
                  const res = onUnlockWithDesktop
                    ? await onUnlockWithDesktop()
                    : { ok: false, error: L('未绑定桌面端解锁回调', 'Desktop unlock callback missing') };
                  setLoading(false);
                  if (!res.ok) {
                    setError(res.error || L('桌面端生物识别解锁失败', 'Biometric unlock failed'));
                  }
                }}
                className="w-full py-2.5 px-4 rounded-xl bg-blue-50 hover:bg-blue-100 dark:bg-blue-500/20 dark:hover:bg-blue-500/30 border border-blue-200 dark:border-blue-400/40 text-blue-700 dark:text-blue-200 font-semibold text-sm flex items-center justify-center gap-2 transition disabled:opacity-60 cursor-pointer"
              >
                <Fingerprint className="w-4.5 h-4.5 text-blue-600 dark:text-blue-300" />
                {t('unlockWithBiometric', { bio: bioLabel })}
              </button>
            )}
          </div>
        </div>

        <div className="space-y-2.5">
          <div className="flex items-center justify-between">
            {onStartAddAccount ? (
              <button
                type="button"
                onClick={() => onStartAddAccount()}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline transition cursor-pointer"
              >
                {t('addAnotherAccount')}
              </button>
            ) : (
              <span />
            )}
            <button
              type="button"
              onClick={() => setConfirmLogout(true)}
              className="inline-flex items-center gap-1 text-xs font-medium text-rose-600 dark:text-rose-400 hover:text-rose-500 transition cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              {t('logoutAccount')}
            </button>
          </div>
          <ConfirmDialog
            open={confirmLogout}
            title={L('退出当前账号', 'Sign Out')}
            description={L(
              '退出后将清除本浏览器中的加密缓存，下次使用需重新登录。',
              'Local encrypted cache in this browser will be cleared. You will need to sign in again.',
            )}
            confirmLabel={L('确认退出', 'Sign Out')}
            onCancel={() => setConfirmLogout(false)}
            onConfirm={() => {
              setConfirmLogout(false);
              void onLogout();
            }}
          />
          <div className="pt-2.5 border-t border-slate-200/80 dark:border-slate-800 flex items-center justify-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
            <span>{t('securityFooterExt')}</span>
          </div>
        </div>
      </div>
    );
  }

  // Logged out -> Sign In Screen
  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const server: ServerConfig =
      preset === 'custom' ? { preset: 'custom', baseUrl: customUrl.trim() } : { preset };

    if (preset === 'custom') {
      if (!customUrl.trim()) {
        setError(L('请输入自托管 Bitwarden / Vaultwarden 服务器地址', 'Please enter a self-hosted Bitwarden / Vaultwarden server URL'));
        return;
      }
      const granted = await requestCustomHostPermission(customUrl);
      if (!granted) {
        setError(L('需要授予该自托管域名的网络访问权限才能连接服务器', 'Host permission is required to connect to this self-hosted server'));
        return;
      }
    }

    setLoading(true);
    const res = await onLogin({
      server,
      email,
      masterPassword,
      twoFactor:
        challenge?.kind === 'two_factor'
          ? { provider: selectedProvider, token: otpCode, remember: remember2fa }
          : undefined,
      newDeviceOtp: challenge?.kind === 'new_device' ? otpCode : undefined,
    });
    setLoading(false);

    if (!res.ok) {
      if (res.challenge) {
        setChallenge(res.challenge);
        setWebAuthnStarted(false);
        setEmailSentMsg(null);
        if (res.challenge.kind === 'two_factor' && res.challenge.providers.length > 0) {
          const preferred =
            res.challenge.providers.find((p) => p === TwoFactorProviderType.WebAuthn) ??
            res.challenge.providers.find((p) => p === TwoFactorProviderType.Authenticator) ??
            res.challenge.providers.find((p) => p === TwoFactorProviderType.Email) ??
            res.challenge.providers[0];
          setSelectedProvider(preferred);
        }
        setOtpCode('');
        setError(null);
      } else {
        setError(res.error || L('登录失败，请检查账号或主密码', 'Incorrect email or master password.'));
      }
    }
  };

  const currentServer: ServerConfig =
    preset === 'custom' ? { preset: 'custom', baseUrl: customUrl.trim() } : { preset };

  const handleLaunchWebAuthn = async () => {
    if (!challenge || challenge.kind !== 'two_factor') return;
    setError(null);
    const challengeOptions = (challenge.providers2?.[String(TwoFactorProviderType.WebAuthn)] ??
      challenge.providers2?.[7]) as Record<string, unknown> | null | undefined;
    if (!challengeOptions) {
      setError(L('服务器未返回 Passkey / WebAuthn 挑战参数，请返回重新点击登录', 'Server did not return WebAuthn challenge parameters. Go back and try signing in again.'));
      return;
    }

    if (preset === 'custom') {
      const granted = await requestCustomHostPermission(customUrl);
      if (!granted) {
        setError(L('需要授予自托管域名权限以打开 Passkey 验证窗口', 'Host permission is required to open the Passkey verification window'));
        return;
      }
    }

    setLoading(true);
    const res = await onStartWebAuthn2fa({
      server: currentServer,
      email,
      masterPassword,
      challengeOptions,
      remember: remember2fa,
    });
    setLoading(false);

    if (res.ok) {
      setWebAuthnStarted(true);
    } else {
      setError(res.error || L('无法启动 Passkey 验证窗口', 'Could not open Passkey verification window'));
    }
  };

  const handleSendEmailCode = async () => {
    setError(null);
    setEmailSentMsg(null);
    setLoading(true);
    const res = await onSendEmail2fa({
      server: currentServer,
      email,
      masterPassword,
    });
    setLoading(false);
    if (res.ok) {
      setEmailSentMsg(L('已请求服务器发送邮箱验证码，请查收邮件。', 'Verification code requested. Please check your email.'));
    } else {
      setError(res.error || L('发送邮箱验证码失败', 'Failed to send email verification code'));
    }
  };

  const isWebAuthnChallenge =
    challenge?.kind === 'two_factor' && selectedProvider === TwoFactorProviderType.WebAuthn;
  const isEmailChallenge =
    challenge?.kind === 'two_factor' && selectedProvider === TwoFactorProviderType.Email;
  const emailHint =
    challenge?.kind === 'two_factor'
      ? String(
          (challenge.providers2?.['1'] as Record<string, unknown> | null)?.Email ||
            (challenge.providers2?.['1'] as Record<string, unknown> | null)?.email ||
            ''
        )
      : '';

  return (
    <div className="flex flex-col h-full justify-between px-5 py-5 overflow-y-auto aw-scroll bg-gradient-to-b from-slate-50 to-white dark:from-[#12151C] dark:to-[#161A23]">
      <div className="animate-fade-up">
        {onCancelAddAccount && (
          <button
            type="button"
            onClick={onCancelAddAccount}
            className="mb-1 inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
          >
            ← {L('返回当前账号', 'Back to current account')}
          </button>
        )}
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center pt-1">
          <AsterLogo size={46} className="shadow-md shadow-blue-500/20 rounded-2xl" />
          <h1 className="mt-3 text-lg font-bold tracking-tight text-slate-900 dark:text-white">
            {t('signInTitle')}
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {L('兼容官方 Bitwarden Cloud 与自托管 Vaultwarden', 'Compatible with Bitwarden Cloud & Self-Hosted Vaultwarden')}
          </p>
        </div>

        {/* Challenge Step (WebAuthn Passkey / 2FA / New Device OTP) */}
        {challenge ? (
          <form
            onSubmit={
              isWebAuthnChallenge
                ? (e) => {
                    e.preventDefault();
                    handleLaunchWebAuthn();
                  }
                : handleSignIn
            }
            className="mt-4 space-y-3"
          >
            <div className="p-3.5 rounded-xl bg-blue-50/75 dark:bg-blue-500/10 border border-blue-200/80 dark:border-blue-500/30">
              <div className="text-xs font-semibold text-blue-900 dark:text-blue-200 flex items-center gap-1.5">
                {isWebAuthnChallenge ? (
                  <Fingerprint className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                ) : isEmailChallenge ? (
                  <Mail className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                ) : (
                  <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                )}
                <span>
                  {challenge.kind === 'new_device'
                    ? L('新设备登录保护（邮箱验证）', 'New Device Verification')
                    : getTwoFaLabel(selectedProvider, L) || L('需要两步验证 (2FA)', 'Two-Step Verification')}
                </span>
              </div>
              <p className="mt-1 text-[11px] text-blue-700/85 dark:text-blue-300/85 leading-relaxed">
                {challenge.kind === 'new_device'
                  ? L(
                      '服务器已向您的邮箱发送了新设备验证码，请输入后继续登录。',
                      'Your server sent a new-device verification code to your email. Enter it below to continue.'
                    )
                  : isWebAuthnChallenge
                    ? L(
                        '点击下方按钮完成 Passkey / 安全密钥验证，完成后自动解锁。',
                        'Click below to verify with your Passkey or security key. Your vault will unlock automatically.'
                      )
                    : isEmailChallenge
                      ? `${L('请点击下方发送验证码到', 'Click below to send a verification code to')} ${emailHint || L('您的注册邮箱', 'your email')}`
                      : L('请输入两步验证动态码以完成登录。', 'Enter your two-step verification code to sign in.')}
              </p>
            </div>

            {challenge.kind === 'two_factor' && challenge.providers.length > 1 && (
              <div>
                <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  {L('切换验证方式', 'Switch verification method')}
                </label>
                <AsterSelect
                  value={String(selectedProvider)}
                  onChange={(val) => {
                    setSelectedProvider(Number(val) as TwoFactorProviderType);
                    setError(null);
                    setWebAuthnStarted(false);
                    setEmailSentMsg(null);
                  }}
                  className="w-full inline-flex items-center justify-between gap-2 px-3 py-2 text-xs rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white cursor-pointer"
                  options={challenge.providers.map((p) => ({
                    value: String(p),
                    label: getTwoFaLabel(p, L) || `${L('验证方式', 'Method')} #${p}`,
                  }))}
                />
              </div>
            )}

            {isWebAuthnChallenge ? (
              <div className="space-y-2.5">
                {webAuthnStarted && (
                  <div className="px-3 py-2.5 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-[11px] text-emerald-700 dark:text-emerald-300 leading-relaxed">
                    {L(
                      '已在弹出窗口发起 Passkey 验证。在弹出窗口确认后，密码库会在后台自动解锁并同步！',
                      'Passkey prompt opened. Confirm in the popup window and your vault will unlock and sync automatically.'
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-2">
                {isEmailChallenge && (
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleSendEmailCode}
                    className="w-full py-2 rounded-xl border border-blue-200 dark:border-blue-500/40 bg-blue-50/50 dark:bg-blue-500/10 text-xs font-semibold text-blue-700 dark:text-blue-300 hover:bg-blue-100/60 transition cursor-pointer"
                  >
                    {L('发送验证码到邮箱', 'Send Verification Code')}
                  </button>
                )}
                {emailSentMsg && (
                  <div className="text-[11px] text-emerald-600 dark:text-emerald-400">
                    {emailSentMsg}
                  </div>
                )}
                <div>
                  <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                    {challenge.kind === 'new_device'
                      ? L('邮箱新设备验证码', 'Email Verification Code')
                      : selectedProvider === TwoFactorProviderType.YubiKey
                        ? L('轻触 YubiKey 输入 OTP', 'Touch YubiKey for OTP')
                        : L('验证码', 'Verification Code')}
                  </label>
                  <input
                    type="text"
                    autoFocus
                    inputMode={selectedProvider === TwoFactorProviderType.YubiKey ? 'text' : 'numeric'}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value)}
                    placeholder={
                      selectedProvider === TwoFactorProviderType.YubiKey
                        ? L('请轻触 YubiKey...', 'Touch your YubiKey...')
                        : challenge.kind === 'new_device' || selectedProvider === TwoFactorProviderType.Email
                          ? L('输入 6-8 位邮箱验证码', 'Enter 6-8 digit email code')
                          : L('输入 6 位验证码', 'Enter 6-digit code')
                    }
                    className="w-full px-3.5 py-2.5 text-center font-mono-code text-base tracking-[0.2em] rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                  />
                </div>
              </div>
            )}

            {challenge.kind === 'two_factor' && (
              <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={remember2fa}
                  onChange={(e) => setRemember2fa(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                {L('在此设备上记住两步验证', 'Remember two-step verification on this device')}
              </label>
            )}

            {error && (
              <div className="flex items-start gap-2 px-3 py-2 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-600 dark:text-rose-400">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setChallenge(null);
                  setError(null);
                  setWebAuthnStarted(false);
                }}
                className="px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
              >
                {L('返回', 'Back')}
              </button>
              <button
                type="submit"
                disabled={loading || (!isWebAuthnChallenge && !otpCode.trim())}
                className="flex-1 flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 disabled:opacity-50 text-white text-sm font-semibold shadow-sm transition cursor-pointer"
              >
                {loading ? (
                  <span className="w-4 h-4 border-2 border-white/40 border-t-white rounded-full animate-spin" />
                ) : isWebAuthnChallenge ? (
                  <>
                    <Fingerprint className="w-4 h-4" />
                    <span>
                      {webAuthnStarted
                        ? L('重新打开 Passkey 窗口', 'Reopen Passkey Window')
                        : L('使用 Passkey / 安全密钥验证', 'Verify with Passkey / Security Key')}
                    </span>
                  </>
                ) : (
                  L('验证并解锁', 'Verify & Unlock')
                )}
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleSignIn} className="mt-5 space-y-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                {L('电子邮箱', 'Email')}
              </label>
              <input
                type="email"
                required
                autoFocus
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full px-3.5 py-2.5 text-sm rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500 transition"
              />
            </div>

            <div>
              <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                {L('主密码', 'Master Password')}
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full pl-3.5 pr-9 py-2.5 text-sm rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500 transition"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Compact Single-Row Server Selector */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1.5 shrink-0">
                  <Globe className="w-3.5 h-3.5 text-slate-400" />
                  {L('服务器', 'Server')}
                </span>
                <AsterSelect
                  compact
                  value={preset}
                  onChange={(val) => updatePreset(val as ServerPreset)}
                  className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100/90 dark:bg-slate-800/90 border border-slate-200/80 dark:border-slate-700/80 text-[11px] font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
                  options={[
                    { value: 'us', label: L('bitwarden.com (官方 US)', 'bitwarden.com (US)') },
                    { value: 'eu', label: L('bitwarden.eu (官方 EU)', 'bitwarden.eu (EU)') },
                    { value: 'custom', label: L('自托管 (Vaultwarden)', 'Self-Hosted (Vaultwarden)') },
                  ]}
                />
              </div>
              {preset === 'custom' && (
                <div className="relative">
                  <Globe className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="url"
                    value={customUrl}
                    onChange={(e) => updateCustomUrl(e.target.value)}
                    placeholder="https://vault.yourdomain.com"
                    className="w-full pl-9 pr-3 py-2 text-xs rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-blue-500"
                  />
                </div>
              )}
            </div>

            {error && webVault && /更新的客户端|newer client/i.test(error) && (
              <button type="button" className="w-full p-3 rounded-xl bg-blue-600 text-white text-sm cursor-pointer break-all"
                onClick={() => { setMasterPassword(''); void chrome.tabs.create({url:webVault}); }}>
                {L('使用网页版登录', 'Continue in web vault')} · {new URL(webVault).host}
              </button>
            )}
            {error && (
              <div className="flex items-start gap-2 px-3 py-2 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-600 dark:text-rose-400">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading || !email || !masterPassword}
              className="w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-[#0A66FF] hover:bg-blue-600 active:scale-[0.99] disabled:opacity-50 text-white text-sm font-semibold shadow-sm shadow-blue-500/25 transition cursor-pointer"
            >
              {loading ? (
                <>
                  <span className="w-4 h-4 border-2 border-white/40 border-t-white rounded-full animate-spin" />
                  <span>{L('正在登录...', 'Signing in...')}</span>
                </>
              ) : (
                <>
                  <span>{L('登录', 'Sign in')}</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>
        )}
      </div>

      {/* Bottom Security Badge */}
      <div className="pt-3">
        <div className="flex items-center justify-center gap-1.5 text-[10px] text-slate-400 dark:text-slate-500">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
          <span>{t('securityFooterExt')}</span>
        </div>
      </div>
    </div>
  );
}
