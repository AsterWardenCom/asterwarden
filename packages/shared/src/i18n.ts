import { EXTRA_TRANSLATIONS } from './i18n-catalog';

export type ExtraLocale = 'zh-TW' | 'ja' | 'ko' | 'es' | 'fr' | 'de';
export type ResolvedLocale = 'zh-CN' | 'en' | ExtraLocale;
export type LanguagePreference = 'auto' | ResolvedLocale;

export const SUPPORTED_LOCALES: readonly ResolvedLocale[] = [
  'en',
  'es',
  'fr',
  'de',
  'zh-CN',
  'zh-TW',
  'ko',
  'ja',
] as const;

export const LANGUAGE_LABELS: Record<ResolvedLocale, string> = {
  en: 'English',
  es: 'Español',
  fr: 'Français',
  de: 'Deutsch',
  'zh-CN': '简体中文',
  'zh-TW': '繁體中文',
  ko: '한국어',
  ja: '日本語',
};

export function getLanguageOptions(autoLabel: string): Array<{ value: LanguagePreference; label: string }> {
  return [
    { value: 'auto', label: autoLabel },
    ...SUPPORTED_LOCALES.map((code) => ({ value: code, label: LANGUAGE_LABELS[code] })),
  ];
}

export function normalizeLocaleTag(raw?: string | null): ResolvedLocale | null {
  if (!raw) return null;
  const s = raw.trim().toLowerCase().replace(/_/g, '-');
  if (!s) return null;
  if (
    s === 'zh-tw' ||
    s === 'zh-hk' ||
    s === 'zh-mo' ||
    s.startsWith('zh-hant') ||
    s.includes('-tw') ||
    s.includes('-hk') ||
    s.includes('-mo')
  ) {
    if (s.startsWith('zh')) return 'zh-TW';
  }
  if (s === 'zh' || s.startsWith('zh')) return 'zh-CN';
  if (s === 'ja' || s.startsWith('ja-')) return 'ja';
  if (s === 'ko' || s.startsWith('ko-')) return 'ko';
  if (s === 'es' || s.startsWith('es-')) return 'es';
  if (s === 'fr' || s.startsWith('fr-')) return 'fr';
  if (s === 'de' || s.startsWith('de-')) return 'de';
  if (s === 'en' || s.startsWith('en-')) return 'en';
  return null;
}

export function detectSystemLocale(hint?: string): ResolvedLocale {
  if (hint) {
    return normalizeLocaleTag(hint) ?? 'en';
  }
  const candidates: string[] = [];
  const chromeApi = (
    globalThis as { chrome?: { i18n?: { getUILanguage?: () => string } } }
  ).chrome;
  if (chromeApi?.i18n?.getUILanguage) {
    try {
      const uiLang = chromeApi.i18n.getUILanguage();
      if (uiLang) candidates.push(uiLang);
    } catch {
      // ignore outside extension context
    }
  }
  if (typeof navigator !== 'undefined') {
    if (navigator.language) candidates.push(navigator.language);
    if (Array.isArray(navigator.languages)) {
      for (const lang of navigator.languages) {
        if (lang) candidates.push(lang);
      }
    }
  }
  if (candidates.length === 0 && typeof Intl !== 'undefined') {
    try {
      const loc = Intl.DateTimeFormat().resolvedOptions().locale;
      if (loc) candidates.push(loc);
    } catch {
      // ignore
    }
  }
  for (const tag of candidates) {
    const matched = normalizeLocaleTag(tag);
    if (matched) return matched;
  }
  return 'en';
}

export function resolveLocale(
  pref?: LanguagePreference | string | null,
  hint?: string,
): ResolvedLocale {
  if (!pref || pref === 'auto') {
    return detectSystemLocale(hint);
  }
  return normalizeLocaleTag(pref) ?? detectSystemLocale(hint);
}

export const COMMON_MESSAGES: Record<ResolvedLocale, Record<string, string>> = {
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
  'zh-TW': {
    appName: 'Aster Warden',
    appTagline: '零知識密碼管理器',
    welcomeBack: '歡迎回來',
    signInTitle: '登入 Aster Warden',
    signInSubtitle: '零知識端對端加密 · 相容 Bitwarden Cloud 與自託管 Vaultwarden',
    securityFooterDesktop: '密碼庫資料在此裝置上解密',
    securityFooterExt: '零知識端對端加密 · 金鑰僅駐留記憶體 · 零明文落碟',
    unlockVault: '解鎖密碼庫',
    unlockWithBiometric: '使用 {bio} 一鍵解鎖',
    masterPasswordPlaceholder: '輸入主密碼（按 Enter 解鎖）',
    masterPasswordDesktopPlaceholder: '輸入主密碼（按 Enter 解鎖）',
    logoutAccount: '登出此帳號',
    addAnotherAccount: '新增其他帳號',
    allItems: '全部項目',
    favorites: '我的最愛',
    login: '登入帳號',
    card: '支付卡',
    identity: '身分資料',
    secureNote: '安全筆記',
    sshKey: 'SSH 金鑰',
    watchtower: '安全健檢',
    send: 'Send',
    generator: '產生器',
    settings: '設定',
    folders: '資料夾',
    trash: '資源回收桶',
    save: '儲存',
    cancel: '取消',
    edit: '編輯',
    delete: '刪除',
    copy: '複製',
    copied: '已複製',
    syncNow: '立即同步',
    lockNow: '立即鎖定',
    language: '語言',
    languageAuto: '跟隨系統',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: '主題外觀',
    themeSystem: '跟隨系統',
    themeLight: '淺色',
    themeDark: '深色',
    trayOpen: '開啟 Aster Warden',
    trayQuickAccess: '快速存取 (Quick Access)',
    trayLock: '立即鎖定密碼庫',
    trayQuit: '結束 Aster Warden',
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
  ja: {
    appName: 'Aster Warden',
    appTagline: 'ゼロ知識パスワードマネージャー',
    welcomeBack: 'おかえりなさい',
    signInTitle: 'Aster Warden にログイン',
    signInSubtitle: 'ゼロ知識 E2EE · Bitwarden Cloud / 自ホスト Vaultwarden 完全互換',
    securityFooterDesktop: '保管庫データはこのデバイス上で復号されます',
    securityFooterExt: 'ゼロ知識 E2EE · 鍵はメモリ内のみ保持 · ディスク平文保存なし',
    unlockVault: '保管庫をロック解除',
    unlockWithBiometric: '{bio} でロック解除',
    masterPasswordPlaceholder: 'マスターパスワード（Enter で解除）',
    masterPasswordDesktopPlaceholder: 'マスターパスワード（Enter で解除）',
    logoutAccount: 'ログアウト',
    addAnotherAccount: '別のアカウントを追加',
    allItems: 'すべての項目',
    favorites: 'お気に入り',
    login: 'ログイン',
    card: 'カード',
    identity: '個人情報',
    secureNote: 'セキュアノート',
    sshKey: 'SSH 鍵',
    watchtower: 'セキュリティ診断',
    send: 'Send',
    generator: 'ジェネレーター',
    settings: '設定',
    folders: 'フォルダー',
    trash: 'ゴミ箱',
    save: '保存',
    cancel: 'キャンセル',
    edit: '編集',
    delete: '削除',
    copy: 'コピー',
    copied: 'コピーしました',
    syncNow: '今すぐ同期',
    lockNow: '今すぐロック',
    language: '言語',
    languageAuto: 'システムに従う',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: '外観',
    themeSystem: 'システム',
    themeLight: 'ライト',
    themeDark: 'ダーク',
    trayOpen: 'Aster Warden を開く',
    trayQuickAccess: 'クイックアクセス',
    trayLock: '保管庫をロック',
    trayQuit: 'Aster Warden を終了',
  },
  ko: {
    appName: 'Aster Warden',
    appTagline: '영지식 비밀번호 관리자',
    welcomeBack: '다시 오신 것을 환영합니다',
    signInTitle: 'Aster Warden 로그인',
    signInSubtitle: '영지식 종단간 암호화 · Bitwarden Cloud 및 Vaultwarden 호환',
    securityFooterDesktop: '보관함 데이터는 이 기기에서 복호화됩니다',
    securityFooterExt: '영지식 E2EE · 키는 메모리에만 유지 · 디스크 평문 저장 없음',
    unlockVault: '보관함 잠금 해제',
    unlockWithBiometric: '{bio}(으)로 잠금 해제',
    masterPasswordPlaceholder: '마스터 비밀번호 (Enter로 해제)',
    masterPasswordDesktopPlaceholder: '마스터 비밀번호 (Enter로 해제)',
    logoutAccount: '로그아웃',
    addAnotherAccount: '다른 계정 추가',
    allItems: '모든 항목',
    favorites: '즐겨찾기',
    login: '로그인',
    card: '카드',
    identity: '신원 정보',
    secureNote: '보안 노트',
    sshKey: 'SSH 키',
    watchtower: '보안 점검',
    send: 'Send',
    generator: '생성기',
    settings: '설정',
    folders: '폴더',
    trash: '휴지통',
    save: '저장',
    cancel: '취소',
    edit: '편집',
    delete: '삭제',
    copy: '복사',
    copied: '복사됨',
    syncNow: '지금 동기화',
    lockNow: '지금 잠그기',
    language: '언어',
    languageAuto: '시스템 기본값',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: '테마',
    themeSystem: '시스템',
    themeLight: '라이트',
    themeDark: '다크',
    trayOpen: 'Aster Warden 열기',
    trayQuickAccess: '빠른 액세스',
    trayLock: '보관함 잠그기',
    trayQuit: 'Aster Warden 종료',
  },
  es: {
    appName: 'Aster Warden',
    appTagline: 'Gestor de contraseñas de conocimiento cero',
    welcomeBack: 'Bienvenido de nuevo',
    signInTitle: 'Iniciar sesión en Aster Warden',
    signInSubtitle: 'Cifrado E2EE · Compatible con Bitwarden Cloud y Vaultwarden',
    securityFooterDesktop: 'Tu bóveda se descifra en este dispositivo',
    securityFooterExt: 'Cifrado E2EE · Claves solo en memoria · Cero texto plano en disco',
    unlockVault: 'Desbloquear bóveda',
    unlockWithBiometric: 'Desbloquear con {bio}',
    masterPasswordPlaceholder: 'Contraseña maestra (Enter)',
    masterPasswordDesktopPlaceholder: 'Contraseña maestra (Enter para desbloquear)',
    logoutAccount: 'Cerrar sesión',
    addAnotherAccount: 'Añadir otra cuenta',
    allItems: 'Todos los elementos',
    favorites: 'Favoritos',
    login: 'Inicios de sesión',
    card: 'Tarjetas',
    identity: 'Identidades',
    secureNote: 'Notas seguras',
    sshKey: 'Claves SSH',
    watchtower: 'Auditoría de seguridad',
    send: 'Send',
    generator: 'Generador',
    settings: 'Ajustes',
    folders: 'Carpetas',
    trash: 'Papelera',
    save: 'Guardar',
    cancel: 'Cancelar',
    edit: 'Editar',
    delete: 'Eliminar',
    copy: 'Copiar',
    copied: 'Copiado',
    syncNow: 'Sincronizar ahora',
    lockNow: 'Bloquear bóveda',
    language: 'Idioma',
    languageAuto: 'Predeterminado del sistema',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: 'Apariencia',
    themeSystem: 'Sistema',
    themeLight: 'Claro',
    themeDark: 'Oscuro',
    trayOpen: 'Abrir Aster Warden',
    trayQuickAccess: 'Acceso rápido',
    trayLock: 'Bloquear bóveda ahora',
    trayQuit: 'Salir de Aster Warden',
  },
  fr: {
    appName: 'Aster Warden',
    appTagline: 'Gestionnaire de mots de passe à connaissance nulle',
    welcomeBack: 'Bon retour',
    signInTitle: 'Se connecter à Aster Warden',
    signInSubtitle: 'Chiffrement E2EE · Compatible Bitwarden Cloud & Vaultwarden',
    securityFooterDesktop: 'Votre coffre est déchiffré sur cet appareil',
    securityFooterExt: 'Chiffrement E2EE · Clés en mémoire uniquement · Zéro texte clair sur disque',
    unlockVault: 'Déverrouiller le coffre',
    unlockWithBiometric: 'Déverrouiller avec {bio}',
    masterPasswordPlaceholder: 'Mot de passe maître (Entrée)',
    masterPasswordDesktopPlaceholder: 'Mot de passe maître (Entrée pour déverrouiller)',
    logoutAccount: 'Se déconnecter',
    addAnotherAccount: 'Ajouter un autre compte',
    allItems: 'Tous les éléments',
    favorites: 'Favoris',
    login: 'Identifiants',
    card: 'Cartes',
    identity: 'Identités',
    secureNote: 'Notes sécurisées',
    sshKey: 'Clés SSH',
    watchtower: 'Audit de sécurité',
    send: 'Send',
    generator: 'Générateur',
    settings: 'Paramètres',
    folders: 'Dossiers',
    trash: 'Corbeille',
    save: 'Enregistrer',
    cancel: 'Annuler',
    edit: 'Modifier',
    delete: 'Supprimer',
    copy: 'Copier',
    copied: 'Copié',
    syncNow: 'Synchroniser',
    lockNow: 'Verrouiller le coffre',
    language: 'Langue',
    languageAuto: 'Langue du système',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: 'Apparence',
    themeSystem: 'Système',
    themeLight: 'Clair',
    themeDark: 'Sombre',
    trayOpen: 'Ouvrir Aster Warden',
    trayQuickAccess: 'Accès rapide',
    trayLock: 'Verrouiller le coffre',
    trayQuit: 'Quitter Aster Warden',
  },
  de: {
    appName: 'Aster Warden',
    appTagline: 'Zero-Knowledge-Passwortmanager',
    welcomeBack: 'Willkommen zurück',
    signInTitle: 'Bei Aster Warden anmelden',
    signInSubtitle: 'Zero-Knowledge E2EE · Kompatibel mit Bitwarden Cloud & Vaultwarden',
    securityFooterDesktop: 'Ihr Tresor wird lokal auf diesem Gerät entschlüsselt',
    securityFooterExt: 'Zero-Knowledge E2EE · Schlüssel nur im RAM · Kein Klartext auf Festplatte',
    unlockVault: 'Tresor entsperren',
    unlockWithBiometric: 'Mit {bio} entsperren',
    masterPasswordPlaceholder: 'Master-Passwort (Enter)',
    masterPasswordDesktopPlaceholder: 'Master-Passwort (Enter zum Entsperren)',
    logoutAccount: 'Abmelden',
    addAnotherAccount: 'Weiteres Konto hinzufügen',
    allItems: 'Alle Einträge',
    favorites: 'Favoriten',
    login: 'Logins',
    card: 'Karten',
    identity: 'Identitäten',
    secureNote: 'Sichere Notizen',
    sshKey: 'SSH-Schlüssel',
    watchtower: 'Sicherheitsprüfung',
    send: 'Send',
    generator: 'Generator',
    settings: 'Einstellungen',
    folders: 'Ordner',
    trash: 'Papierkorb',
    save: 'Speichern',
    cancel: 'Abbrechen',
    edit: 'Bearbeiten',
    delete: 'Löschen',
    copy: 'Kopieren',
    copied: 'Kopiert',
    syncNow: 'Jetzt synchronisieren',
    lockNow: 'Tresor sperren',
    language: 'Sprache',
    languageAuto: 'Systemsprache',
    languageZh: '简体中文',
    languageEn: 'English',
    theme: 'Erscheinungsbild',
    themeSystem: 'System',
    themeLight: 'Hell',
    themeDark: 'Dunkel',
    trayOpen: 'Aster Warden öffnen',
    trayQuickAccess: 'Schnellzugriff',
    trayLock: 'Tresor jetzt sperren',
    trayQuit: 'Aster Warden beenden',
  },
};

export type CommonMessageKey =
  | 'appName'
  | 'appTagline'
  | 'welcomeBack'
  | 'signInTitle'
  | 'signInSubtitle'
  | 'securityFooterDesktop'
  | 'securityFooterExt'
  | 'unlockVault'
  | 'unlockWithBiometric'
  | 'masterPasswordPlaceholder'
  | 'masterPasswordDesktopPlaceholder'
  | 'logoutAccount'
  | 'addAnotherAccount'
  | 'allItems'
  | 'favorites'
  | 'login'
  | 'card'
  | 'identity'
  | 'secureNote'
  | 'sshKey'
  | 'watchtower'
  | 'send'
  | 'generator'
  | 'settings'
  | 'folders'
  | 'trash'
  | 'save'
  | 'cancel'
  | 'edit'
  | 'delete'
  | 'copy'
  | 'copied'
  | 'syncNow'
  | 'lockNow'
  | 'language'
  | 'languageAuto'
  | 'languageZh'
  | 'languageEn'
  | 'theme'
  | 'themeSystem'
  | 'themeLight'
  | 'themeDark'
  | 'trayOpen'
  | 'trayQuickAccess'
  | 'trayLock'
  | 'trayQuit';

export function tCommon(
  locale: ResolvedLocale,
  key: CommonMessageKey,
  vars?: Record<string, string | number>,
): string {
  let str: string = COMMON_MESSAGES[locale]?.[key] ?? COMMON_MESSAGES.en[key] ?? COMMON_MESSAGES['zh-CN'][key];
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
  }
  return str;
}

// Common Simplified -> Traditional character fallback for dynamic zh-TW strings not in static catalog
const S2T_MAP: Record<string, string> = {
  个: '個', 为: '為', 义: '義', 书: '書', 买: '買', 产: '產', 仅: '僅', 从: '從',
  优: '優', 会: '會', 传: '傳', 体: '體', 余: '餘', 侧: '側', 侦: '偵', 储: '儲',
  两: '兩', 关: '關', 兴: '興', 内: '內', 写: '寫', 决: '決', 净: '淨', 准: '準',
  创: '創', 删: '刪', 别: '別', 刷: '刷', 制: '製', 动: '動', 务: '務', 劳: '勞',
  区: '區', 协: '協', 单: '單', 卖: '賣', 历: '歷', 压: '壓', 参: '參', 发: '發',
  变: '變', 叠: '疊', 号: '號', 启: '啟', 员: '員', 响: '響', 唤: '喚', 器: '器',
  国: '國', 图: '圖', 块: '塊', 坚: '堅', 报: '報', 场: '場', 境: '境', 备: '備',
  复: '複', 够: '夠', 头: '頭', 夹: '夾', 奖: '獎', 实: '實', 审: '審', 密: '密',
  寻: '尋', 导: '導', 将: '將', 专: '專', 对: '對', 层: '層', 属: '屬', 币: '幣',
  带: '帶', 帮: '幫', 并: '並', 广: '廣', 库: '庫', 应: '應', 建: '建', 开: '開',
  异: '異', 强: '強', 归: '歸', 录: '錄', 当: '當', 彻: '徹', 径: '徑', 待: '待',
  态: '態', 总: '總', 恢: '恢', 恶: '惡', 悬: '懸', 户: '戶', 护: '護', 换: '換',
  据: '據', 损: '損', 授: '授', 接: '接', 控: '控', 提: '提', 插: '插', 搜: '搜',
  摆: '擺', 携: '攜', 操: '操', 改: '改', 效: '效', 敏: '敏', 数: '數', 整: '整',
  断: '斷', 无: '無', 时: '時', 显: '顯', 暂: '暫', 权: '權', 条: '條', 来: '來',
  构: '構', 极: '極', 标: '標', 核: '核', 检: '檢', 栏: '欄', 档: '檔', 欢: '歡',
  毁: '毀', 气: '氣', 汇: '匯', 汉: '漢', 没: '沒', 测: '測', 浏: '瀏', 消: '消',
  添: '添', 清: '清', 温: '溫', 满: '滿', 漏: '漏', 演: '演', 点: '點', 独: '獨',
  现: '現', 环: '環', 码: '碼', 确: '確', 离: '離', 种: '種', 秘: '秘', 称: '稱',
  移: '移', 程: '程', 稳: '穩', 窗: '窗', 端: '端', 签: '簽', 简: '簡', 算: '算',
  管: '管', 类: '類', 级: '級', 约: '約', 线: '線', 组: '組', 经: '經', 结: '結',
  给: '給', 统: '統', 继: '繼', 续: '續', 维: '維', 缓: '緩', 编: '編', 缩: '縮',
  网: '網', 罗: '羅', 置: '置', 联: '聯', 肤: '膚', 脱: '脫', 脑: '腦', 腾: '騰',
  临: '臨', 节: '節', 范: '範', 获: '獲', 藏: '藏', 补: '補', 装: '裝', 览: '覽',
  观: '觀', 规: '規', 视: '視', 觉: '覺', 解: '解', 触: '觸', 计: '計', 认: '認',
  让: '讓', 议: '議', 记: '記', 许: '許', 论: '論', 设: '設', 访: '訪', 证: '證',
  评: '評', 识: '識', 详: '詳', 语: '語', 误: '誤', 说: '說', 请: '請', 读: '讀',
  调: '調', 账: '帳', 质: '質', 费: '費', 资: '資', 赋: '賦', 赎: '贖', 赚: '賺',
  赠: '贈', 跃: '躍', 跨: '跨', 载: '載', 轻: '輕', 输: '輸', 迁: '遷', 过: '過',
  运: '運', 进: '進', 远: '遠', 违: '違', 连: '連', 迟: '遲', 适: '適', 选: '選',
  遗: '遺', 邮: '郵', 邻: '鄰', 释: '釋', 里: '裡', 重: '重', 鉴: '鑑', 钥: '鑰',
  钟: '鐘', 钮: '鈕', 钱: '錢', 钻: '鑽', 铁: '鐵', 链: '鏈', 锁: '鎖', 错: '錯',
  键: '鍵', 长: '長', 门: '門', 闭: '閉', 问: '問', 闲: '閒', 间: '間', 阅: '閱',
  防: '防', 阻: '阻', 陆: '陸', 际: '際', 随: '隨', 隐: '隱', 难: '難', 集: '集',
  电: '電', 静: '靜', 页: '頁', 顶: '頂', 项: '項', 顺: '順', 须: '須',
  顿: '頓', 预: '預', 领: '領', 频: '頻', 题: '題', 颜: '顏', 额: '額', 风: '風',
  飞: '飛', 馆: '館', 验: '驗', 默: '默', 齐: '齊', 齿: '齒', 龄: '齡', 龙: '龍',
  贴: '貼', 簿: '簿', 帐: '帳', 软: '軟', 件: '件', 盘: '盤',
};

function fallbackZhTW(zh: string): string {
  const phrased = zh
    .replace(/剪贴板/g, '剪貼簿')
    .replace(/软件/g, '軟體')
    .replace(/硬件/g, '硬體')
    .replace(/网络/g, '網路')
    .replace(/服务器/g, '伺服器')
    .replace(/默认/g, '預設')
    .replace(/登录/g, '登入')
    .replace(/退出登录/g, '登出')
    .replace(/账号/g, '帳號')
    .replace(/文件夹/g, '資料夾')
    .replace(/回收站/g, '資源回收桶')
    .replace(/密码库/g, '密碼庫')
    .replace(/密钥/g, '金鑰')
    .replace(/内存/g, '記憶體')
    .replace(/磁盘/g, '磁碟')
    .replace(/菜单/g, '選單')
    .replace(/弹窗/g, '彈出視窗')
    .replace(/插件/g, '擴充功能')
    .replace(/扩展/g, '擴充')
    .replace(/支持/g, '支援')
    .replace(/信息/g, '資訊')
    .replace(/数据/g, '資料')
    .replace(/创建/g, '建立')
    .replace(/保存/g, '儲存')
    .replace(/设置/g, '設定');
  let out = '';
  for (const ch of phrased) {
    out += S2T_MAP[ch] ?? ch;
  }
  return out;
}

function translateDynamic(locale: ExtraLocale, en: string): string | null {
  let m: RegExpMatchArray | null;
  if ((m = en.match(/^(\d+)\s*min$/i))) {
    const n = m[1];
    return { 'zh-TW': `${n} 分鐘`, ja: `${n} 分`, ko: `${n}분`, es: `${n} min`, fr: `${n} min`, de: `${n} Min.` }[locale];
  }
  if ((m = en.match(/^(\d+)m$/i))) {
    const n = m[1];
    return { 'zh-TW': `${n} 分鐘`, ja: `${n}分`, ko: `${n}분`, es: `${n} min`, fr: `${n} min`, de: `${n} Min.` }[locale];
  }
  if ((m = en.match(/^(\d+)\s*hours?$/i)) || (m = en.match(/^(\d+)h$/i))) {
    const n = m[1];
    return { 'zh-TW': `${n} 小時`, ja: `${n} 時間`, ko: `${n}시간`, es: `${n} h`, fr: `${n} h`, de: `${n} Std.` }[locale];
  }
  if ((m = en.match(/^(\d+)s$/i))) {
    const n = m[1];
    return { 'zh-TW': `${n} 秒`, ja: `${n}秒`, ko: `${n}초`, es: `${n} s`, fr: `${n} s`, de: `${n} Sek.` }[locale];
  }
  if ((m = en.match(/^Auto-lock\s+(.+)$/i))) {
    const rest = m[1];
    return {
      'zh-TW': `自動鎖定 ${rest}`,
      ja: `自動ロック ${rest}`,
      ko: `자동 잠금 ${rest}`,
      es: `Bloqueo automático: ${rest}`,
      fr: `Verrouillage auto : ${rest}`,
      de: `Auto-Sperre: ${rest}`,
    }[locale];
  }
  if ((m = en.match(/^Score\s+(\d+)$/i))) {
    const n = m[1];
    return {
      'zh-TW': `安全分 ${n}`,
      ja: `スコア ${n}`,
      ko: `보안 점수 ${n}`,
      es: `Puntuación ${n}`,
      fr: `Score ${n}`,
      de: `Bewertung ${n}`,
    }[locale];
  }
  if ((m = en.match(/^(\d+)\s+issues found$/i))) {
    const n = m[1];
    return {
      'zh-TW': `${n} 項待優化`,
      ja: `${n} 件の問題`,
      ko: `${n}개 항목 주의`,
      es: `${n} problemas`,
      fr: `${n} problèmes`,
      de: `${n} Probleme`,
    }[locale];
  }
  if ((m = en.match(/^(\d+)\s+items?$/i))) {
    const n = m[1];
    return {
      'zh-TW': `${n} 個項目`,
      ja: `${n} 件`,
      ko: `${n}개 항목`,
      es: `${n} elementos`,
      fr: `${n} éléments`,
      de: `${n} Einträge`,
    }[locale];
  }
  return null;
}

export function translatePair(locale: ResolvedLocale, zh: string, en: string): string {
  if (locale === 'zh-CN') return zh;
  if (locale === 'en') return en;
  const hit = EXTRA_TRANSLATIONS[en]?.[locale] ?? EXTRA_TRANSLATIONS[zh]?.[locale];
  if (hit) return hit;
  const dyn = translateDynamic(locale, en);
  if (dyn) return dyn;
  if (locale === 'zh-TW') return fallbackZhTW(zh);
  return en;
}

/**
 * Translate raw Bitwarden / Vaultwarden / HTTP / Network errors into clean, localized user messages.
 * Never leaks raw JSON payloads (`{"validationErrors":...}`) or untranslated English strings to users.
 */
export function localizeError(raw: unknown, locale: ResolvedLocale): string {
  const L = (zh: string, en: string) => translatePair(locale, zh, en);
  const str = String(raw instanceof Error ? raw.message : raw ?? '')
    .replace(/^Error:\s*/i, '')
    .trim();
  if (!str) {
    return L('操作失败，请稍后重试', 'Operation failed. Please try again.');
  }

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

  if (lower.includes('v1_conflict')) {
    return L(
      '该项目已在其他设备更新，请重新同步并加载最新版本后再保存（本地草稿已保留）',
      'This item changed on another device. Sync and reload the latest version before saving (your local draft is preserved).',
    );
  }
  if (lower.includes('reprompt_required')) {
    return L(
      '该项目已启用主密码二次确认，请先验证主密码后再操作',
      'This item is protected by Master Password Reprompt. Verify your master password first.',
    );
  }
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

  if (jsonStart > 0) {
    const clean = extracted.replace(/HTTP\s+\d+\s+[A-Za-z\s]+:\s*/i, '').trim();
    if (clean && !clean.startsWith('{')) return clean;
  }
  return str;
}

export function createTranslator(locale: ResolvedLocale) {
  const isEn = locale !== 'zh-CN' && locale !== 'zh-TW';
  return {
    locale,
    isEn,
    L: (zh: string, en: string) => translatePair(locale, zh, en),
    t: (key: CommonMessageKey, vars?: Record<string, string | number>) =>
      tCommon(locale, key, vars),
    localizeError: (raw: unknown) => localizeError(raw, locale),
  };
}
