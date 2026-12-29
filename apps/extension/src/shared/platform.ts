export type ExtensionOs = 'win' | 'mac' | 'linux' | 'other';

export interface NavigatorLike {
  platform?: string;
  userAgent?: string;
  userAgentData?: { platform?: string };
}

export function normalizeRuntimePlatformOs(os?: string | null): ExtensionOs {
  const lower = (os || '').toLowerCase();
  if (lower === 'win') return 'win';
  if (lower === 'mac') return 'mac';
  if (lower === 'linux' || lower === 'openbsd') return 'linux';
  return 'other';
}

export function detectOsFromNavigator(
  nav: NavigatorLike | undefined = typeof navigator !== 'undefined'
    ? (navigator as NavigatorLike)
    : undefined,
): ExtensionOs {
  const hint = nav?.userAgentData?.platform || '';
  const platform = nav?.platform || '';
  const ua = nav?.userAgent || '';
  const combined = `${hint} ${platform} ${ua}`;

  if (/Android/i.test(combined)) return 'other';
  if (/Mac|iPhone|iPad|iPod|Darwin/i.test(hint || platform || ua)) return 'mac';
  if (/Win/i.test(hint || platform || ua)) return 'win';
  if (/Linux|X11|Ubuntu|Debian|Fedora|Arch|FreeBSD|OpenBSD/i.test(combined)) return 'linux';
  return 'other';
}

export function getDesktopBiometricLabel(os: ExtensionOs): string | null {
  if (os === 'mac') return 'Touch ID';
  if (os === 'win') return 'Windows Hello';
  return null;
}

export function supportsDesktopBiometric(os: ExtensionOs): boolean {
  return getDesktopBiometricLabel(os) !== null;
}

export function formatNativeMessagingError(rawError: string, os: ExtensionOs): string {
  const base = rawError || '桌面端未连接';
  if (
    os === 'linux' &&
    /not found|exited|forbidden|disconnected/i.test(base)
  ) {
    return `${base}（Linux 提示：请在桌面端重新配对扩展；Snap / Flatpak 沙箱版浏览器会拦截 Native Messaging，建议使用官方 .deb / APT 版浏览器）`;
  }
  return base;
}
