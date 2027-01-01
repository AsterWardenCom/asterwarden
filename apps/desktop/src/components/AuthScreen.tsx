import { webVaultAddress } from '@asterwarden/shared';
import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  ArrowLeft,
  Eye,
  EyeOff,
  Fingerprint,
  Globe,
  KeyRound,
  Loader2,
  LockOpen,
  LogOut,
  Mail,
  Plus,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import { AsterLogo } from './BrandMark';
import { AsterSelect } from './AsterSelect';
import { ConfirmDialog } from './ConfirmDialog';
import { WindowControls } from './WindowControls';
import { useI18n } from '../i18n';
import {
  IS_MAC,
  type AuthChallenge,
  type AuthRequestState,
  type BiometricAvailability,
  type ServerConfig,
  type VaultSnapshot,
} from '../types';

interface AuthScreenProps {
  snapshot: VaultSnapshot;
  addingAccount: boolean;
  onCancelAddAccount: () => void;
  onStartAddAccount: () => void;
  onSnapshotUpdate: (snap: VaultSnapshot) => void;
  onToast: (msg: string) => void;
}

type AuthTab = 'password' | 'device' | 'apikey';

export const AuthScreen: React.FC<AuthScreenProps> = ({
  snapshot,
  addingAccount,
  onCancelAddAccount,
  onStartAddAccount,
  onSnapshotUpdate,
  onToast,
}) => {
  const { L, t, localizeError } = useI18n();
  const isLocked = snapshot.status === 'locked' && !addingAccount;
  const [authTab, setAuthTab] = useState<AuthTab>('password');
  const [unlockMode, setUnlockMode] = useState<'password' | 'pin'>(() => localStorage.getItem('aw_unlock_method') === 'pin' && snapshot.pinEnabled ? 'pin' : 'password');

  const [preset, setPreset] = useState<'us' | 'eu' | 'custom'>(() => {
    const saved = localStorage.getItem('aw_last_server_preset');
    return saved === 'eu' || saved === 'custom' ? saved : 'us';
  });
  const [customUrl, setCustomUrl] = useState(() => localStorage.getItem('aw_last_server_url') || '');
  useEffect(() => {
    localStorage.setItem('aw_last_server_preset', preset);
  }, [preset]);
  useEffect(() => {
    if (preset === 'custom') localStorage.setItem('aw_last_server_url', customUrl);
  }, [preset, customUrl]);
  const webVault = webVaultAddress(preset, customUrl);
  const [email, setEmail] = useState('');
  useEffect(() => {
    if (addingAccount || snapshot.status !== 'logged_out' || !snapshot.account) return;
    const {server, email} = snapshot.account;
    setEmail(email); setPreset(server.preset); setCustomUrl(server.baseUrl || '');
    setPassword(''); setOtp(''); setChallenge(null);
  }, [snapshot.status, snapshot.accountId, addingAccount]);
  const [password, setPassword] = useState('');
  const [pin, setPin] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  useEffect(() => {
    const hide = () => { setShowPwd(false); setCapsLock(false); };
    window.addEventListener('blur', hide);
    const timer = showPwd ? window.setTimeout(hide, 30000) : undefined;
    return () => { window.removeEventListener('blur', hide); window.clearTimeout(timer); };
  }, [showPwd]);

  // API key fields
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');

  // 2FA & Device Login state
  const [challenge, setChallenge] = useState<AuthChallenge | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<number | null>(null);
  const [otp, setOtp] = useState('');
  const [remember2fa, setRemember2fa] = useState(true);
  const [deviceReq, setDeviceReq] = useState<AuthRequestState | null>(null);
  const [pendingDevice2faReq, setPendingDevice2faReq] = useState<AuthRequestState | null>(null);
  const [hasRemembered2fa, setHasRemembered2fa] = useState(false);

  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [bioAvail, setBioAvail] = useState<BiometricAvailability | null>(null);
  const [passkeyActive, setPasskeyActive] = useState(false);
  const [confirmLogout, setConfirmLogout] = useState(false);

  const pwdInputRef = useRef<HTMLInputElement>(null);
  const pinInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (isLocked) {
      setUnlockMode(snapshot.pinEnabled && localStorage.getItem('aw_unlock_method') === 'pin' ? 'pin' : 'password');
    }
  }, [isLocked, snapshot.accountId, snapshot.pinEnabled]);

  // SECURITY INVARIANT: Always clear sensitive password/pin fields on mount & whenever entering Locked state!
  useEffect(() => {
    setPassword('');
    setShowPwd(false);
    setPin('');
    setOtp('');
    setError(null);
    setPendingDevice2faReq(null);
    setDeviceReq(null);
    if (isLocked) {
      setTimeout(() => {
        if (snapshot.pinEnabled && unlockMode === 'pin') {
          pinInputRef.current?.focus();
        } else {
          pwdInputRef.current?.focus();
        }
      }, 60);
    }
  }, [isLocked, snapshot.accountId, snapshot.account?.email, unlockMode, snapshot.pinEnabled]);

  useEffect(() => {
    window.asterwarden
      .invoke<BiometricAvailability>('biometric_status')
      .then(setBioAvail)
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (authTab !== 'device' || !email.includes('@')) {
      setHasRemembered2fa(false);
      return;
    }
    const server: ServerConfig = {
      preset,
      baseUrl: preset === 'custom' ? customUrl.trim() : null,
    };
    window.asterwarden
      .invoke<{ remembered: boolean }>('has_remembered_2fa', { server, email: email.trim() })
      .then((res) => setHasRemembered2fa(Boolean(res?.remembered)))
      .catch(() => setHasRemembered2fa(false));
  }, [authTab, preset, customUrl, email]);

  // Poll Login with Device every 2.5 seconds while active
  useEffect(() => {
    if (!deviceReq) return;
    const server: ServerConfig = {
      preset,
      baseUrl: preset === 'custom' ? customUrl.trim() : null,
    };
    const timer = setInterval(async () => {
      try {
        const res = await window.asterwarden.invoke<{
          status: string;
          snapshot?: VaultSnapshot;
          challenge?: AuthChallenge;
        }>('poll_device_login', { server, email: email.trim(), request: deviceReq });
        if (res.status === 'approved' && res.snapshot) {
          setDeviceReq(null);
          setPendingDevice2faReq(null);
          setBusy(null);
          onSnapshotUpdate(res.snapshot);
          onToast(L('已通过另一台设备授权登录', 'Approved via another device'));
        } else if (res.status === 'denied') {
          setDeviceReq(null);
          setBusy(null);
          setError(L('登录请求已在另一台设备上被拒绝（或已过期）', 'Login request was denied or expired'));
        } else if (res.status === 'two_factor_required' && res.challenge) {
          const ch = res.challenge;
          setPendingDevice2faReq(deviceReq);
          setDeviceReq(null);
          setBusy(null);
          setChallenge(ch);
          setSelectedProvider(
            ch.providers.includes(7)
              ? 7
              : ch.providers.includes(0)
                ? 0
                : ch.providers.includes(1)
                  ? 1
                  : (ch.providers[0] ?? null),
          );
          onToast(
            L(
              '另一台设备已批准，请完成本次两步验证（完成后自动记住本机）',
              'Device approved! Complete 2FA once to trust this device',
            ),
          );
        }
      } catch (e) {
        setDeviceReq(null);
        setBusy(null);
        setError(localizeError(e));
      }
    }, 2500);
    return () => clearInterval(timer);
  }, [deviceReq, preset, customUrl, email, onSnapshotUpdate, onToast, L, localizeError]);

  const currentServer = (): ServerConfig => ({
    preset,
    baseUrl: preset === 'custom' ? customUrl.trim() : null,
  });

  const handleUnlockPassword = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!password) {
      setError(L('请输入主密码', 'Please enter your master password'));
      return;
    }
    setError(null);
    setBusy(L('正在本地派生密钥并解密 SQLite 密码库...', 'Deriving keys and decrypting local vault...'));
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('unlock', { password });
      setPassword('');
      localStorage.setItem('aw_unlock_method', 'password');
      onSnapshotUpdate(snap);
      onToast(L('密码库已解锁', 'Vault unlocked'));
    } catch (err) {
      setError(localizeError(err));
    } finally {
      setBusy(null);
    }
  };

  const handleUnlockPin = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!pin.trim()) {
      setError(L('请输入本地 PIN 码', 'Please enter your local PIN'));
      return;
    }
    setError(null);
    setBusy(L('正在验证 Argon2id PIN 码...', 'Verifying Argon2id PIN...'));
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('unlock_pin', { pin });
      setPin('');
      localStorage.setItem('aw_unlock_method', 'pin');
      onSnapshotUpdate(snap);
      onToast(L('已通过 PIN 码解锁', 'Unlocked with PIN'));
    } catch (err) {
      setError(localizeError(err));
    } finally {
      setBusy(null);
    }
  };

  const handleUnlockBiometric = async () => {
    setError(null);
    const bioName = bioAvail?.label || 'Windows Hello';
    setBusy(`${L('正在唤起生物识别验证', 'Prompting biometric verification')} (${bioName})...`);
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('unlock_biometric');
      setPassword('');
      onSnapshotUpdate(snap);
      onToast(`${L('已通过生物识别快速解锁', 'Unlocked with biometrics')} (${bioName})`);
    } catch (err) {
      setError(localizeError(err));
    } finally {
      setBusy(null);
    }
  };

  const submitLogin = async (explicit2fa?: { provider: number; token: string; remember: boolean }) => {
    if (!pendingDevice2faReq && (!email.trim() || !password)) {
      setError(L('请输入邮箱与主密码', 'Please enter email and master password'));
      return;
    }
    setError(null);
    setBusy(L('正在连接服务器并进行零知识认证...', 'Authenticating with server...'));
    try {
      const isNewDev = challenge?.kind === 'new_device';
      const twoFactor =
        explicit2fa ??
        (!isNewDev && selectedProvider !== null && otp.trim()
          ? { provider: selectedProvider, token: otp.trim(), remember: remember2fa }
          : undefined);

      if (pendingDevice2faReq) {
        const res = await window.asterwarden.invoke<{
          status: string;
          snapshot?: VaultSnapshot;
          challenge?: AuthChallenge;
        }>('poll_device_login', {
          server: currentServer(),
          email: email.trim(),
          request: pendingDevice2faReq,
          twoFactor,
        });
        if (res.status === 'approved' && res.snapshot) {
          setPendingDevice2faReq(null);
          setOtp('');
          setChallenge(null);
          setSelectedProvider(null);
          onSnapshotUpdate(res.snapshot);
          onToast(
            remember2fa
              ? L('已登录并记住本机 2FA 信任', 'Signed in & remembered this device')
              : L('已通过另一台设备授权登录', 'Approved via another device'),
          );
        } else if (res.status === 'two_factor_required' && res.challenge) {
          setChallenge(res.challenge);
          setError(L('两步验证未通过，请重试', 'Two-step verification failed'));
        } else {
          setPendingDevice2faReq(null);
          setChallenge(null);
          setError(L('设备授权已失效，请重新发起推送', 'Device approval expired'));
        }
        return;
      }

      const newDeviceOtp = isNewDev && otp.trim() ? otp.trim() : undefined;

      const res = await window.asterwarden.invoke<{
        outcome: 'unlocked' | 'challenge';
        snapshot?: VaultSnapshot;
        challenge?: AuthChallenge;
      }>('login', {
        server: currentServer(),
        email: email.trim(),
        password,
        twoFactor,
        newDeviceOtp,
      });

      if (res.outcome === 'unlocked' && res.snapshot) {
        setPassword('');
        setOtp('');
        setChallenge(null);
        setSelectedProvider(null);
        onSnapshotUpdate(res.snapshot);
        onToast(L('已安全登录并启用实时同步', 'Signed in securely with real-time sync'));
      } else if (res.outcome === 'challenge' && res.challenge) {
        const ch = res.challenge;
        setChallenge(ch);
        if (ch.kind === 'new_device') {
          setSelectedProvider(null);
        } else if (ch.providers.includes(7)) {
          setSelectedProvider(7);
        } else if (ch.providers.includes(0)) {
          setSelectedProvider(0);
        } else if (ch.providers.includes(1)) {
          setSelectedProvider(1);
        } else if (ch.providers.includes(3)) {
          setSelectedProvider(3);
        } else {
          setSelectedProvider(ch.providers[0] ?? null);
        }
      }
    } catch (err) {
      setError(localizeError(err));
    } finally {
      setBusy(null);
    }
  };

  const handlePasskey2fa = async (useNativeDll: boolean) => {
    if (!challenge?.providers2?.['7']) {
      setError(L('服务器未返回 Passkey 挑战参数', 'Server did not return Passkey challenge parameters'));
      return;
    }
    setError(null);
    setPasskeyActive(true);
    setBusy(
      useNativeDll
        ? L('请在 Windows 安全中心完成本地密钥验证...', 'Complete security key verification in Windows Security...')
        : L(
            '已打开浏览器原生 HTTPS Passkey 页面，请完成扫码或指纹授权...',
            'Opened browser Passkey page. Complete verification or scan QR code...',
          ),
    );
    try {
      const res = await window.asterwarden.invoke<{ token: string }>('webauthn_2fa', {
        server: currentServer(),
        providerData: challenge.providers2['7'],
        useNativeDll,
      });
      setPasskeyActive(false);
      await submitLogin({ provider: 7, token: res.token, remember: remember2fa });
    } catch (err) {
      setPasskeyActive(false);
      setBusy(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const cancelPasskey = async () => {
    await window.asterwarden.invoke('cancel_webauthn_2fa').catch(() => {});
    setPasskeyActive(false);
    setBusy(null);
    setError(L('已取消 Passkey 验证', 'Passkey verification cancelled'));
  };

  const handleSendEmail2fa = async () => {
    setError(null);
    setBusy(L('正在发送邮箱两步验证码...', 'Sending email verification code...'));
    try {
      await window.asterwarden.invoke('send_email_2fa', {
        server: currentServer(),
        email: email.trim(),
        password,
      });
      onToast(L('邮箱验证码已发送，请查收邮件', 'Verification code sent to your email'));
    } catch (err) {
      setError(localizeError(err));
    } finally {
      setBusy(null);
    }
  };

  const handleApiKeyLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!clientId.trim() || !clientSecret.trim() || !password) {
      setError(
        L(
          '请填写 Client ID、Client Secret 以及用于解密本地密文的主密码',
          'Please enter Client ID, Client Secret, and Master Password',
        ),
      );
      return;
    }
    setError(null);
    setBusy(L('正在通过 Bitwarden API Key 登录...', 'Signing in with Bitwarden API Key...'));
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('login_api_key', {
        server: currentServer(),
        clientId: clientId.trim(),
        clientSecret: clientSecret.trim(),
        password,
      });
      setPassword('');
      setClientSecret('');
      onSnapshotUpdate(snap);
      onToast(L('已通过 API Key 登录', 'Signed in with API Key'));
    } catch (err) {
      setError(localizeError(err));
    } finally {
      setBusy(null);
    }
  };

  const handleStartDeviceLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email.trim()) {
      setError(L('请输入要登录的账号邮箱', 'Please enter your account email'));
      return;
    }
    setError(null);
    setBusy(L('正在向已登录设备推送无密码审批请求...', 'Sending login approval request to your devices...'));
    try {
      const req = await window.asterwarden.invoke<AuthRequestState>('start_device_login', {
        server: currentServer(),
        email: email.trim(),
      });
      setDeviceReq(req);
      setBusy(L('等待另一台设备（手机/网页端）确认批准...', 'Waiting for approval on another device...'));
    } catch (err) {
      setBusy(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSwitchAccount = async (accountId: string) => {
    try {
      const snap = await window.asterwarden.invoke<VaultSnapshot>('switch_account', { accountId });
      onSnapshotUpdate(snap);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleLogout = async () => {
    const snap = await window.asterwarden.invoke<VaultSnapshot>('logout');
    setPassword('');
    onSnapshotUpdate(snap);
    onToast(L('已安全移除当前账号缓存', 'Removed local account cache securely'));
  };

  const providerLabel = (p: number) => {
    switch (p) {
      case 7:
        return L('Passkey / 安全密钥', 'Passkey / Security Key');
      case 0:
        return L('验证器 TOTP', 'Authenticator TOTP');
      case 1:
        return L('邮箱验证码', 'Email Verification Code');
      case 3:
        return 'YubiKey OTP';
      case 2:
      case 6:
        return L('Duo 验证', 'Duo Verification');
      default:
        return `${L('两步验证', 'Two-Step Verification')} (${p})`;
    }
  };

  return (
    <div className="h-full w-full flex flex-col bg-gradient-to-br from-slate-50 via-blue-50/40 to-slate-100 dark:from-[#090d14] dark:via-[#0e1523] dark:to-[#090d14] relative overflow-hidden">
      {/* Minimal Drag Titlebar (macOS keeps traffic lights clean without overlapping logo/title; Linux renders window controls) */}
      <div
        onDoubleClick={() => {
          if (window.asterwarden?.platform === 'linux') {
            void window.asterwarden.windowToggleMaximize?.();
          }
        }}
        className="h-9 w-full app-drag flex items-center pl-4 pr-0 gap-2 shrink-0 bg-[var(--aw-sidebar)] border-b border-[var(--aw-border)]/70"
      >
        {!(window.asterwarden?.platform === 'darwin' || IS_MAC) && (
          <>
            <AsterLogo size={18} />
            <span className="text-xs font-semibold tracking-tight text-slate-600 dark:text-slate-400">
              Aster Warden
            </span>
          </>
        )}
        <WindowControls />
      </div>

      {/* Subtle ambient glow */}
      <div className="pointer-events-none absolute -top-24 left-1/2 -translate-x-1/2 w-[520px] h-[260px] rounded-full bg-blue-500/12 dark:bg-blue-500/10 blur-3xl" />

      <div className="flex-1 flex items-center justify-center p-6 overflow-y-auto">
        <motion.div
          key={isLocked ? `lock-${snapshot.account?.email}` : `login-${authTab}-${challenge?.kind || ''}`}
          initial={{ opacity: 0, y: 16, scale: 0.98 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
          className="w-full max-w-[440px] rounded-3xl bg-white/90 dark:bg-[#141b28]/90 backdrop-blur-xl border border-slate-200/90 dark:border-slate-800 shadow-[0_24px_70px_-20px_rgba(15,23,42,0.22)] dark:shadow-[0_24px_70px_-20px_rgba(0,0,0,0.65)] p-7 relative"
        >
          {addingAccount && (
            <button
              onClick={onCancelAddAccount}
              className="absolute top-5 right-5 p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition cursor-pointer"
              title={L('返回', 'Back')}
            >
              <X className="w-4 h-4" />
            </button>
          )}

          {/* Header */}
          <div className="flex flex-col items-center text-center mb-6">
            <AsterLogo size={56} className="shadow-lg shadow-blue-600/25 rounded-2xl mb-3.5" />
            <h1 className="text-xl font-bold text-slate-900 dark:text-white tracking-tight">
              {isLocked
                ? t('welcomeBack')
                : challenge
                  ? challenge.kind === 'new_device'
                    ? L('新设备安全验证', 'New Device Verification')
                    : L('两步身份验证', 'Two-Step Verification')
                  : addingAccount
                    ? L('添加 Bitwarden 账号', 'Add Bitwarden Account')
                    : t('signInTitle')}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {isLocked
                ? `${snapshot.account?.email} · ${
                    snapshot.account?.isDemo
                      ? L('本地加密演示库', 'Local Encrypted Demo Vault')
                      : snapshot.account?.server.baseUrl || snapshot.account?.server.preset.toUpperCase()
                  }`
                : t('signInSubtitle')}
            </p>
          </div>

          {/* LOCKED SCREEN */}
          {isLocked ? (
            <div className="space-y-4">
              {/* Multi-account switcher pills if > 1 accounts */}
              {snapshot.accounts.length > 1 && (
                <div className="flex flex-wrap gap-1.5 justify-center">
                  {snapshot.accounts.map((acc) => (
                    <button
                      key={acc.id}
                      onClick={() => handleSwitchAccount(acc.id)}
                      className={`px-2.5 py-1 rounded-full text-xs font-medium transition cursor-pointer border ${
                        acc.isActive
                          ? 'bg-blue-600/12 text-blue-600 dark:text-blue-400 border-blue-500/40'
                          : 'bg-slate-100 dark:bg-slate-800/80 text-slate-600 dark:text-slate-400 border-transparent hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      {acc.email}
                    </button>
                  ))}
                </div>
              )}

              {/* Toggle Password vs PIN */}
              {snapshot.pinEnabled && (
                <div className="grid grid-cols-2 p-1 rounded-xl bg-slate-100 dark:bg-slate-800/80 text-xs font-medium">
                  <button
                    type="button"
                    onClick={() => setUnlockMode('password')}
                    className={`py-1.5 rounded-lg transition cursor-pointer ${
                      unlockMode === 'password'
                        ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-sm'
                        : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {L('主密码解锁', 'Master Password')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setUnlockMode('pin')}
                    className={`py-1.5 rounded-lg transition cursor-pointer ${
                      unlockMode === 'pin'
                        ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-sm'
                        : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {L('PIN 码快速解锁', 'PIN Unlock')}
                  </button>
                </div>
              )}

              {unlockMode === 'pin' && snapshot.pinEnabled ? (
                <form onSubmit={handleUnlockPin} className="space-y-3">
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      ref={pinInputRef}
                      type="password"
                      autoComplete="off"
                      value={pin}
                      onChange={(e) => setPin(e.target.value)}
                      placeholder={L('输入本地 PIN 码（回车解锁）', 'Enter PIN (Press Enter)')}
                      className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/50 focus:border-blue-500 transition"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={!!busy}
                    className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold shadow-md shadow-blue-600/20 flex items-center justify-center gap-2 transition disabled:opacity-60 cursor-pointer"
                  >
                    {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <LockOpen className="w-4 h-4" />}
                    {L('PIN 码解锁', 'Unlock with PIN')}
                  </button>
                </form>
              ) : (
                <form onSubmit={handleUnlockPassword} className="space-y-3">
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      ref={pwdInputRef}
                      onKeyUp={event => setCapsLock(event.getModifierState('CapsLock'))}
                      onBlur={() => setCapsLock(false)}
                      type={showPwd ? 'text' : 'password'}
                      autoComplete="off"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={t('masterPasswordDesktopPlaceholder')}
                      className="w-full pl-10 pr-10 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/50 focus:border-blue-500 transition"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPwd((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                    >
                      {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {capsLock && <p role="status" className="text-xs text-amber-600 dark:text-amber-300">{L('大写锁定已开启','Caps Lock is on')}</p>}
                  <button
                    type="submit"
                    disabled={!!busy}
                    className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold shadow-md shadow-blue-600/20 flex items-center justify-center gap-2 transition disabled:opacity-60 cursor-pointer"
                  >
                    {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <LockOpen className="w-4 h-4" />}
                    {t('unlockVault')}
                  </button>
                </form>
              )}

              {/* Windows Hello Biometric Quick Unlock (placed below Master Password unlock) */}
              {snapshot.biometricEnabled && (
                <button
                  type="button"
                  disabled={!!busy}
                  onClick={handleUnlockBiometric}
                  className="w-full py-2.5 px-4 rounded-xl bg-blue-50 hover:bg-blue-100 dark:bg-blue-500/20 dark:hover:bg-blue-500/30 border border-blue-200 dark:border-blue-400/40 text-blue-700 dark:text-blue-200 font-semibold text-sm flex items-center justify-center gap-2 transition disabled:opacity-60 cursor-pointer"
                >
                  <Fingerprint className="w-4.5 h-4.5 text-blue-600 dark:text-blue-300" />
                  {t('unlockWithBiometric', { bio: bioAvail?.label || 'Windows Hello' })}
                </button>
              )}

              {error && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-600 dark:text-rose-400">
                  {error}
                </div>
              )}
              {busy && (
                <div className="flex items-center justify-center gap-2 text-xs text-blue-600 dark:text-blue-400">
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {busy}
                </div>
              )}

              <div className="pt-2 flex items-center justify-between text-xs border-t border-slate-200/80 dark:border-slate-800">
                <button
                  type="button"
                  onClick={onStartAddAccount}
                  className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  {t('addAnotherAccount')}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmLogout(true)}
                  className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400 hover:text-rose-500 font-medium transition cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  {t('logoutAccount')}
                </button>
              </div>
              <ConfirmDialog
                open={confirmLogout}
                title={L('退出当前账号', 'Sign Out')}
                description={
                  snapshot.syncStatus.pendingCount
                    ? `${L('未上传的修改', 'Pending changes')}: ${snapshot.syncStatus.pendingCount}. ${L('退出会丢失这些修改并清除本机缓存和解锁设置，建议先同步。', 'Signing out will lose these changes and clear the local cache and unlock settings. Sync first to keep your changes.')}`
                    : L(
                        '退出后将清除本机加密缓存、生物识别与 PIN 绑定，下次需重新登录。',
                        'Local encrypted cache, biometric and PIN unlock will be cleared. You will need to sign in again.',
                      )
                }
                confirmLabel={L('确认退出', 'Sign Out')}
                onCancel={() => setConfirmLogout(false)}
                onConfirm={() => {
                  setConfirmLogout(false);
                  void handleLogout();
                }}
              />
            </div>
          ) : (
            /* LOGIN / 2FA / DEVICE / API KEY */
            <div className="space-y-4">
              {!challenge && authTab !== 'password' && (
                <div className="flex items-center justify-between">
                  <button
                    type="button"
                    onClick={() => {
                      setAuthTab('password');
                      setError(null);
                      setDeviceReq(null);
                      setPendingDevice2faReq(null);
                      setOtp('');
                    }}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 transition cursor-pointer"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    {L('返回密码登录', 'Back to password login')}
                  </button>
                  <span className="text-[11px] font-semibold text-blue-600 dark:text-blue-400">
                    {authTab === 'device' ? L('其他设备批准登录', 'Log in with device') : 'API Key'}
                  </span>
                </div>
              )}

              {/* 2FA CHALLENGE VIEW */}
              {challenge ? (
                <div className="space-y-4">
                  {challenge.kind === 'two_factor' && challenge.providers.length > 1 && (
                    <div className="flex flex-wrap gap-1.5">
                      {challenge.providers.map((p) => (
                        <button
                          key={p}
                          type="button"
                          onClick={() => setSelectedProvider(p)}
                          className={`px-3 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer ${
                            selectedProvider === p
                              ? 'bg-blue-600 text-white border-blue-600'
                              : 'bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                          }`}
                        >
                          {providerLabel(p)}
                        </button>
                      ))}
                    </div>
                  )}

                  {challenge.kind === 'two_factor' && selectedProvider === 7 ? (
                    <div className="space-y-3">
                      <div className="p-3 rounded-2xl bg-blue-500/10 border border-blue-500/25 text-xs text-blue-700 dark:text-blue-300 leading-relaxed">
                        {L(
                          '请点击下方按钮完成 Passkey / 安全密钥验证，主密码仅留存在本地。',
                          'Verify with your Passkey or security key below. Your master password stays local.',
                        )}
                      </div>
                      <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={remember2fa}
                          onChange={(e) => setRemember2fa(e.target.checked)}
                          className="rounded border-slate-300 accent-blue-600"
                        />
                        {L('在此设备上记住两步验证状态', 'Remember two-step verification on this device')}
                      </label>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            void cancelPasskey();
                            setChallenge(null);
                            setPendingDevice2faReq(null);
                            setSelectedProvider(null);
                            setOtp('');
                            setError(null);
                          }}
                          className="px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-medium cursor-pointer"
                        >
                          <ArrowLeft className="w-4 h-4" />
                        </button>
                        {passkeyActive ? (
                          <button
                            type="button"
                            onClick={cancelPasskey}
                            className="flex-1 py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-sm font-semibold cursor-pointer"
                          >
                            {L('取消验证', 'Cancel Verification')}
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => handlePasskey2fa(false)}
                            className="flex-1 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold flex items-center justify-center gap-2 shadow-md shadow-blue-600/20 cursor-pointer"
                          >
                            <Fingerprint className="w-4 h-4" />
                            {L('使用 Passkey / 手机扫码验证', 'Verify with Passkey / QR Code')}
                          </button>
                        )}
                      </div>
                      {!passkeyActive && (
                        <button
                          type="button"
                          onClick={() => handlePasskey2fa(true)}
                          className="w-full py-1.5 rounded-xl text-[11px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition cursor-pointer"
                        >
                          {L(
                            '改用 Windows 原生安全中心',
                            'Use Windows Native Security instead',
                          )}
                        </button>
                      )}
                    </div>
                  ) : (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        void submitLogin();
                      }}
                      className="space-y-3"
                    >
                      {challenge.kind === 'new_device' && (
                        <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-700 dark:text-amber-300">
                          {L(
                            '服务器已向你的邮箱发送了新设备一次性验证码，请输入后继续登录。',
                            'A one-time new device verification code has been sent to your email. Enter it to continue.',
                          )}
                        </div>
                      )}
                      {selectedProvider === 1 && (
                        <button
                          type="button"
                          onClick={handleSendEmail2fa}
                          className="w-full py-2 rounded-xl bg-blue-600/10 text-blue-600 dark:text-blue-400 text-xs font-medium hover:bg-blue-600/15 transition cursor-pointer"
                        >
                          {L('发送邮箱两步验证码', 'Send Email Verification Code')}
                        </button>
                      )}
                      <input
                        type="password"
                        autoFocus
                        value={otp}
                        onChange={(e) => setOtp(e.target.value)}
                        placeholder={
                          selectedProvider === 3
                            ? L('轻触 YubiKey 输入 OTP...', 'Touch your YubiKey to enter OTP...')
                            : challenge.kind === 'new_device' || selectedProvider === 1
                              ? L('输入 6-8 位邮箱验证码', 'Enter 6-8 digit email code')
                              : L('输入 6 位验证码', 'Enter 6-digit code')
                        }
                        className="w-full px-4 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                      />
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            setChallenge(null);
                            setPendingDevice2faReq(null);
                            setSelectedProvider(null);
                            setOtp('');
                            setError(null);
                          }}
                          className="px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-medium cursor-pointer"
                        >
                          {L('返回', 'Back')}
                        </button>
                        <button
                          type="submit"
                          disabled={!!busy}
                          className="flex-1 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold flex items-center justify-center gap-2 cursor-pointer"
                        >
                          {busy && <Loader2 className="w-4 h-4 animate-spin" />}
                          {L('验证并登录', 'Verify & Sign In')}
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              ) : authTab === 'password' ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void submitLogin();
                  }}
                  className="space-y-3"
                >
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="email"
                      autoFocus
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder={L('电子邮箱', 'Email address')}
                      className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                    />
                  </div>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type={showPwd ? 'text' : 'password'}
                      autoComplete="off"
                      value={password}
                      onKeyUp={(event) => setCapsLock(event.getModifierState('CapsLock'))}
                      onBlur={() => setCapsLock(false)}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={L('主密码', 'Master Password')}
                      className="w-full pl-10 pr-10 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPwd((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                    >
                      {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {capsLock && (
                    <p role="status" className="text-xs text-amber-600 dark:text-amber-300">
                      {L('大写锁定已开启', 'Caps Lock is on')}
                    </p>
                  )}

                  {/* Compact Server Selector */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="inline-flex items-center gap-1.5 shrink-0">
                        <Globe className="w-3.5 h-3.5 text-slate-400" />
                        {L('服务器', 'Server')}
                      </span>
                      <AsterSelect
                        compact
                        value={preset}
                        onChange={(v) => setPreset(v as 'us' | 'eu' | 'custom')}
                        className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-100/90 dark:bg-[#0e141f] border border-slate-200/80 dark:border-slate-700/80 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
                        options={[
                          { value: 'us', label: L('bitwarden.com (官方 US)', 'bitwarden.com (US)') },
                          { value: 'eu', label: L('bitwarden.eu (官方 EU)', 'bitwarden.eu (EU)') },
                          { value: 'custom', label: L('自托管 (Vaultwarden / Bitwarden)', 'Self-Hosted (Vaultwarden)') },
                        ]}
                      />
                    </div>
                    {preset === 'custom' && (
                      <div className="relative">
                        <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                        <input
                          type="url"
                          value={customUrl}
                          onChange={(e) => setCustomUrl(e.target.value)}
                          placeholder="https://vault.yourdomain.com"
                          className="w-full pl-10 pr-4 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                        />
                      </div>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={!!busy}
                    className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold flex items-center justify-center gap-2 shadow-md shadow-blue-600/20 disabled:opacity-60 transition cursor-pointer"
                  >
                    {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
                    {L('登录', 'Sign in')}
                  </button>

                  {/* Secondary Auth Methods (Progressive Disclosure) */}
                  <div className="pt-1 space-y-2">
                    <button
                      type="button"
                      onClick={() => {
                        setAuthTab('device');
                        setError(null);
                        setDeviceReq(null);
                      }}
                      className="w-full py-2 rounded-xl border border-slate-200 dark:border-slate-700/80 hover:bg-slate-50 dark:hover:bg-slate-800/60 text-xs font-medium text-slate-700 dark:text-slate-200 flex items-center justify-center gap-1.5 transition cursor-pointer"
                    >
                      <Smartphone className="w-3.5 h-3.5 text-blue-500" />
                      {L('使用其他设备批准登录', 'Log in with device')}
                    </button>
                    <div className="text-center">
                      <button
                        type="button"
                        onClick={() => {
                          setAuthTab('apikey');
                          setError(null);
                          setDeviceReq(null);
                        }}
                        className="text-[11px] text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 transition cursor-pointer"
                      >
                        {L('使用 API Key 登录', 'Log in with API Key')}
                      </button>
                    </div>
                  </div>
                </form>
              ) : authTab === 'device' ? (
                <form onSubmit={handleStartDeviceLogin} className="space-y-3">
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="inline-flex items-center gap-1.5 shrink-0">
                      <Globe className="w-3.5 h-3.5 text-slate-400" />
                      {L('服务器', 'Server')}
                    </span>
                    <AsterSelect
                      compact
                      value={preset}
                      onChange={(v) => setPreset(v as 'us' | 'eu' | 'custom')}
                      className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-100/90 dark:bg-[#0e141f] border border-slate-200/80 dark:border-slate-700/80 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
                      options={[
                        { value: 'us', label: L('bitwarden.com (官方 US)', 'bitwarden.com (US)') },
                        { value: 'eu', label: L('bitwarden.eu (官方 EU)', 'bitwarden.eu (EU)') },
                        { value: 'custom', label: L('自托管 (Vaultwarden / Bitwarden)', 'Self-Hosted (Vaultwarden)') },
                      ]}
                    />
                  </div>
                  {preset === 'custom' && (
                    <div className="relative">
                      <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="url"
                        value={customUrl}
                        onChange={(e) => setCustomUrl(e.target.value)}
                        placeholder="https://vault.yourdomain.com"
                        className="w-full pl-10 pr-4 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                      />
                    </div>
                  )}
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="email"
                      autoFocus
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder={L('输入已登录其他设备的 Bitwarden 邮箱', 'Enter Bitwarden email signed in on another device')}
                      className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                    />
                  </div>
                  <div
                    className={`px-3 py-2 rounded-xl text-[11px] flex items-center gap-2 ${
                      hasRemembered2fa
                        ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25'
                        : 'bg-slate-100 dark:bg-slate-800/70 text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    <ShieldCheck className={`w-3.5 h-3.5 shrink-0 ${hasRemembered2fa ? 'text-emerald-500' : 'text-blue-500'}`} />
                    <span>
                      {hasRemembered2fa
                        ? L('本机已记住 2FA · 批准后免密直接登录', '2FA remembered · instant login after approval')
                        : L('免主密码推送；首次批准后需完成一次 2FA', 'Passwordless push; first login requires 2FA once')}
                    </span>
                  </div>
                  {deviceReq ? (
                    <div className="p-4 rounded-2xl bg-blue-500/10 border border-blue-500/30 space-y-2 text-center">
                      <div className="text-xs text-slate-600 dark:text-slate-300">
                        {L(
                          '请在手机 Bitwarden App / 网页端核对指纹短语并点击「批准」：',
                          'Verify the fingerprint phrase in your Bitwarden mobile app or web vault and tap Approve:',
                        )}
                      </div>
                      <div className="font-mono text-sm font-bold text-blue-600 dark:text-blue-400 py-1.5 px-3 rounded-lg bg-white/80 dark:bg-slate-900/70">
                        {deviceReq.fingerprintPhrase}
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setDeviceReq(null);
                          setBusy(null);
                        }}
                        className="text-xs text-rose-500 hover:underline cursor-pointer"
                      >
                        {L('取消等待', 'Cancel')}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="submit"
                      disabled={!!busy}
                      className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold flex items-center justify-center gap-2 cursor-pointer"
                    >
                      <Smartphone className="w-4 h-4" />
                      {L('发送登录审批请求', 'Send Approval Request')}
                    </button>
                  )}
                </form>
              ) : (
                <form onSubmit={handleApiKeyLogin} className="space-y-3">
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="inline-flex items-center gap-1.5 shrink-0">
                      <Globe className="w-3.5 h-3.5 text-slate-400" />
                      {L('服务器', 'Server')}
                    </span>
                    <AsterSelect
                      compact
                      value={preset}
                      onChange={(v) => setPreset(v as 'us' | 'eu' | 'custom')}
                      className="inline-flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-100/90 dark:bg-[#0e141f] border border-slate-200/80 dark:border-slate-700/80 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
                      options={[
                        { value: 'us', label: L('bitwarden.com (官方 US)', 'bitwarden.com (US)') },
                        { value: 'eu', label: L('bitwarden.eu (官方 EU)', 'bitwarden.eu (EU)') },
                        { value: 'custom', label: L('自托管 (Vaultwarden / Bitwarden)', 'Self-Hosted (Vaultwarden)') },
                      ]}
                    />
                  </div>
                  {preset === 'custom' && (
                    <div className="relative">
                      <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="url"
                        value={customUrl}
                        onChange={(e) => setCustomUrl(e.target.value)}
                        placeholder="https://vault.yourdomain.com"
                        className="w-full pl-10 pr-4 py-2 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                      />
                    </div>
                  )}
                  <input
                    type="text"
                    autoFocus
                    value={clientId}
                    onChange={(e) => setClientId(e.target.value)}
                    placeholder={L('client_id (例如 user.xxxxxxxx-xxxx-...)', 'client_id (e.g. user.xxxxxxxx-xxxx-...)')}
                    className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                  />
                  <input
                    type="password"
                    value={clientSecret}
                    onChange={(e) => setClientSecret(e.target.value)}
                    placeholder="client_secret"
                    className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                  />
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={L('主密码（仅用于本地解密密文）', 'Master password (local decryption only)')}
                    className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#0e141f] border border-slate-200 dark:border-slate-700/80 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/50"
                  />
                  <button
                    type="submit"
                    disabled={!!busy}
                    className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <KeyRound className="w-4 h-4" />
                    {L('使用 API Key 登录', 'Sign in with API Key')}
                  </button>
                </form>
              )}

            {snapshot.status === 'logged_out' && snapshot.account && !addingAccount &&
              <div role="alert" className="text-sm text-amber-600">{L('会话已失效，请重新登录。未同步的修改保留在本机。','Session expired. Sign in again. Pending changes are kept on this device.')}</div>}
            {error && webVault && /更新的客户端|newer client/i.test(error) && (
              <button type="button" className="w-full p-3 rounded-xl bg-blue-600 text-white text-sm cursor-pointer break-all"
                onClick={() => { setPassword(''); void window.asterwarden.openExternal(webVault); }}>
                {L('使用网页版登录', 'Continue in web vault')} · {new URL(webVault).host}
              </button>
            )}
              <AnimatePresence>
                {error && (
                  <motion.div
                    initial={{ opacity: 0, y: -4 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0 }}
                    className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-600 dark:text-rose-400"
                  >
                    {error}
                  </motion.div>
                )}
              </AnimatePresence>

              {busy && (
                <div className="flex items-center justify-center gap-2 text-xs text-blue-600 dark:text-blue-400">
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {busy}
                </div>
              )}
            </div>
          )}

          {/* Footer security invariant badge */}
          <div className="mt-6 pt-3 border-t border-slate-200/70 dark:border-slate-800/80 flex items-center justify-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
            <span>{t('securityFooterDesktop')}</span>
          </div>
        </motion.div>
      </div>
    </div>
  );
};
