export type LanguagePreference = 'auto' | 'zh-CN' | 'en';
export type ResolvedLocale = 'zh-CN' | 'en';

export function detectSystemLocale(hint?: string): ResolvedLocale {
  let raw = hint;
  const chromeApi = (
    globalThis as { chrome?: { i18n?: { getUILanguage?: () => string } } }
  ).chrome;
  if (!raw && chromeApi?.i18n?.getUILanguage) {
    try {
      raw = chromeApi.i18n.getUILanguage();
    } catch {
      // ignore outside extension context
    }
  }
  if (!raw && typeof navigator !== 'undefined') {
    raw = navigator.language || navigator.languages?.[0];
  }
  if (!raw && typeof Intl !== 'undefined') {
    try {
      raw = Intl.DateTimeFormat().resolvedOptions().locale;
    } catch {
      // ignore
    }
  }
  if (raw && raw.toLowerCase().startsWith('zh')) {
    return 'zh-CN';
  }
  return 'en';
}

export function resolveLocale(
  pref?: LanguagePreference | string | null,
  hint?: string,
): ResolvedLocale {
  if (pref === 'zh-CN' || pref === 'zh') return 'zh-CN';
  if (pref === 'en' || pref === 'en-US') return 'en';
  return detectSystemLocale(hint);
}

export const COMMON_MESSAGES = {
  'zh-CN': {
    appName: 'Aster Warden',
    appTagline: '零知识密码管理器',
    welcomeBack: '欢迎回来',
    signInTitle: '登录 Aster Warden',
    signInSubtitle: '零知识端到端加密 · 兼容 Bitwarden Cloud 与自托管 Vaultwarden',
    securityFooterDesktop: '密码库数据在此设备上解密',
    securityFooterExt: '零知识端到端加密 · 密钥仅驻留内存 · 零明文落盘',
    unlockVault: '解锁密码库',
    unlockWithBiometric: '使用 {bio} 一键解锁',
    masterPasswordPlaceholder: '输入主密码（回车解锁）',
    masterPasswordDesktopPlaceholder: '输入主密码（回车解锁 · 自动英文输入）',
    logoutAccount: '退出此账号',
    addAnotherAccount: '添加其他账号',
    allItems: '全部项目',
    favorites: '收藏夹',
    login: '登录账号',
    card: '银行卡',
    identity: '身份资料',
    secureNote: '安全笔记',
    sshKey: 'SSH 密钥',
    watchtower: '安全体检',
    send: 'Send',
    generator: '生成器',
    settings: '设置',
    folders: '文件夹',
    trash: '回收站',
    save: '保存',
    cancel: '取消',
    edit: '编辑',
    delete: '删除',
    copy: '复制',
    copied: '已复制',
    syncNow: '立即同步',
    lockNow: '立即锁定',
    language: '语言',
    languageAuto: '跟随系统',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: '主题外观',
    themeSystem: '跟随系统',
    themeLight: '浅色',
    themeDark: '深色',
    trayOpen: '打开 Aster Warden',
    trayQuickAccess: '快速访问 (Quick Access)',
    trayLock: '立即锁定密码库',
    trayQuit: '彻底退出 Aster Warden',
  },
  en: {
    appName: 'Aster Warden',
    appTagline: 'Zero-Knowledge Password Manager',
    welcomeBack: 'Welcome Back',
    signInTitle: 'Sign in to Aster Warden',
    signInSubtitle: 'Zero-Knowledge E2EE · Compatible with Bitwarden Cloud & Vaultwarden',
    securityFooterDesktop: 'Your vault is decrypted on this device',
    securityFooterExt: 'Zero-Knowledge E2EE · Keys in Memory Only · Zero Plaintext on Disk',
    unlockVault: 'Unlock Vault',
    unlockWithBiometric: 'Unlock with {bio}',
    masterPasswordPlaceholder: 'Master password (Press Enter)',
    masterPasswordDesktopPlaceholder: 'Master password (Enter to unlock)',
    logoutAccount: 'Sign out',
    addAnotherAccount: 'Add another account',
    allItems: 'All Items',
    favorites: 'Favorites',
    login: 'Logins',
    card: 'Cards',
    identity: 'Identities',
    secureNote: 'Secure Notes',
    sshKey: 'SSH Keys',
    watchtower: 'Watchtower',
    send: 'Send',
    generator: 'Generator',
    settings: 'Settings',
    folders: 'Folders',
    trash: 'Trash',
    save: 'Save',
    cancel: 'Cancel',
    edit: 'Edit',
    delete: 'Delete',
    copy: 'Copy',
    copied: 'Copied',
    syncNow: 'Sync Now',
    lockNow: 'Lock Vault',
    language: 'Language',
    languageAuto: 'System Default',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: 'Appearance',
    themeSystem: 'System',
    themeLight: 'Light',
    themeDark: 'Dark',
    trayOpen: 'Open Aster Warden',
    trayQuickAccess: 'Quick Access',
    trayLock: 'Lock Vault Now',
    trayQuit: 'Quit Aster Warden',
  },
} as const;

export type CommonMessageKey = keyof (typeof COMMON_MESSAGES)['zh-CN'];

export function tCommon(
  locale: ResolvedLocale,
  key: CommonMessageKey,
  vars?: Record<string, string | number>,
): string {
  let str: string = COMMON_MESSAGES[locale][key] ?? COMMON_MESSAGES['zh-CN'][key];
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
  }
  return str;
}

/**
 * Translate raw Bitwarden / Vaultwarden / HTTP / Network errors into clean, localized user messages.
 * Never leaks raw JSON payloads (`{"validationErrors":...}`) or untranslated English strings to users.
 */
export function localizeError(raw: unknown, locale: ResolvedLocale): string {
  const isEn = locale === 'en';
  const L = (zh: string, en: string) => (isEn ? en : zh);
  const str = String(
    raw instanceof Error ? raw.message : raw ?? '',
  )
    .replace(/^Error:\s*/i, '')
    .trim();
  if (!str) {
    return L('操作失败，请稍后重试', 'Operation failed. Please try again.');
  }

  // Try to extract inner message if server returned `HTTP xxx: { "message": ... }`
  let extracted = str;
  const jsonStart = str.indexOf('{');
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(str.slice(jsonStart)) as Record<string, unknown>;
      const inner =
        (parsed.ErrorModel as { Message?: string } | undefined)?.Message ||
        (parsed.errorModel as { message?: string } | undefined)?.message ||
        (typeof parsed.error_description === 'string' ? parsed.error_description : '') ||
        (typeof parsed.message === 'string' ? parsed.message : '') ||
        (typeof parsed.Message === 'string' ? parsed.Message : '');
      if (inner) extracted = `${str.slice(0, jsonStart)} ${inner}`.trim();
    } catch {
      // keep raw str for pattern matching
    }
  }

  const lower = `${str} ${extracted}`.toLowerCase();

  if (lower.includes('v2_conflict')) {
    return L(
      '该项目或文件夹已在其他设备更新，请同步后再试',
      'This item or folder changed on another device. Sync and try again.',
    );
  }
  if (lower.includes('v2_web_edit')) {
    return L(
      '该项目包含扩展暂不支持的附加字段或附件，请在网页保险库中编辑',
      'This item has attachments or extra fields that must be edited in the Web Vault.',
    );
  }
  if (lower.includes('v2_write_unconfirmed')) {
    return L(
      '未能确认服务器已保存本次更改，请同步核对后重试',
      'Could not confirm the server saved your changes. Sync and check before retrying.',
    );
  }
  if (lower.includes('429') || lower.includes('too many requests') || lower.includes('slow down')) {
    return L(
      '请求过于频繁，服务器已限流（429），请稍候 1 分钟后再试',
      'Too many requests (429). Please wait a minute and try again.',
    );
  }
  if (
    lower.includes('invalid_client_version') ||
    lower.includes('please update your app to continue using bitwarden')
  ) {
    return L(
      '服务器要求使用更新的客户端。请使用兼容版本登录，或打开该服务器的网页版。',
      'This server requires a newer client. Use a compatible version or open the server’s web vault.',
    );
  }
  if (lower.includes('authentication request with the same device already exists')) {
    return L(
      '该设备登录请求已被处理（已在其他设备批准或已失效）',
      'This device login request has already been handled on another device.',
    );
  }
  if (lower.includes('device verification failed')) {
    return L(
      '设备身份校验失败，请重新登录此客户端后再试',
      'Device verification failed. Please sign in again and retry.',
    );
  }
  if (
    lower.includes("authrequest doesn't exist") ||
    lower.includes('auth request not found')
  ) {
    return L(
      '登录请求已过期、已取消，或当前设备尚未在服务器注册（新设备请先用主密码或 API Key 登录一次）',
      'Login request expired, cancelled, or this device is not registered yet.',
    );
  }
  if (
    lower.includes('two_factor_required_after_device_approval') ||
    lower.includes('twofactorproviders') ||
    lower.includes('2fa token not provided')
  ) {
    return L(
      '另一台设备已批准，但您的账号开启了两步验证（Passkey/2FA），服务器仍要求完成两步验证；若要免 2FA 登录请使用「API Key」页签',
      'Device approved, but your account requires Two-Step Verification. Use the API Key tab to sign in without 2FA.',
    );
  }
  if (lower.includes('username or password is incorrect') || lower.includes('invalid_username_or_password')) {
    return L(
      '邮箱或主密码不正确，请检查后重试',
      'Incorrect email or master password.',
    );
  }
  if (lower.includes('username or access code is incorrect')) {
    return L(
      '设备授权已过期或网络 IP 发生变化，请重新发起请求',
      'Device approval expired or IP address changed. Please request again.',
    );
  }
  if (lower.includes('two-step token is invalid') || lower.includes('invalid two factor')) {
    return L(
      '两步验证码无效或已过期，请重试',
      'Invalid or expired two-step verification code.',
    );
  }
  if (lower.includes('401') || lower.includes('unauthorized')) {
    return L(
      '登录会话已过期，请重新登录',
      'Session expired. Please sign in again.',
    );
  }
  if (lower.includes('403') || lower.includes('forbidden')) {
    return L('无权限执行此操作 (403)', 'Access denied (403).');
  }
  if (lower.includes('resource not found') || lower.includes('404')) {
    return L('目标资源不存在或已被删除', 'Requested resource was not found.');
  }
  if (
    lower.includes('500') ||
    lower.includes('502') ||
    lower.includes('503') ||
    lower.includes('504')
  ) {
    return L(
      '服务器暂时不可用，请稍后重试',
      'Server is temporarily unavailable. Please try again later.',
    );
  }
  if (
    lower.includes('failed to fetch') ||
    lower.includes('networkerror') ||
    lower.includes('error sending request') ||
    lower.includes('dns error') ||
    lower.includes('timed out') ||
    lower.includes('timeout')
  ) {
    return L(
      '网络连接失败或超时，请检查网络与服务器地址',
      'Network connection failed or timed out. Check your network and server URL.',
    );
  }
  if (lower.includes('未知请求类型')) {
    return L(
      '扩展后台服务尚未重载：请前往 chrome://extensions 点击 Aster Warden 的刷新图标后重试',
      'Extension background worker is outdated. Click Reload on Aster Warden in chrome://extensions.',
    );
  }

  // Strip raw JSON tail so we never dump raw server JSON payloads to users
  if (jsonStart > 0) {
    const clean = extracted.replace(/HTTP\s+\d+\s+[A-Za-z\s]+:\s*/i, '').trim();
    if (clean && !clean.startsWith('{')) return clean;
  }
  return str;
}

export function createTranslator(locale: ResolvedLocale) {
  const isEn = locale === 'en';
  return {
    locale,
    isEn,
    L: (zh: string, en: string) => (isEn ? en : zh),
    t: (key: CommonMessageKey, vars?: Record<string, string | number>) =>
      tCommon(locale, key, vars),
    localizeError: (raw: unknown) => localizeError(raw, locale),
  };
}
