import { translatePair } from '@asterwarden/shared';

export type CipherType = 'Login' | 'SecureNote' | 'Card' | 'Identity' | 'SshKey';

export interface DecryptedUri {
  uri: string;
  matchType: number | null;
}

export interface DecryptedLogin {
  username: string;
  password: string;
  totp: string;
  uris: string[];
  uriItems: DecryptedUri[];
  hasPasskey: boolean;
  passwordRevisionDate?: string | null;
}

export interface DecryptedCard {
  cardholderName: string;
  brand: string;
  number: string;
  expMonth: string;
  expYear: string;
  code: string;
}

export interface DecryptedIdentity {
  title: string;
  firstName: string;
  middleName: string;
  lastName: string;
  company: string;
  email: string;
  phone: string;
  address1: string;
  address2: string;
  address3: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
  ssn: string;
  username: string;
  passportNumber: string;
  licenseNumber: string;
}

export interface DecryptedSshKey {
  privateKey: string;
  publicKey: string;
  keyFingerprint: string;
}

export interface DecryptedField {
  name: string;
  value: string;
  hidden: boolean;
  fieldType: number; // 0=Text, 1=Hidden, 2=Boolean, 3=Linked
  linkedId?: number | null;
}

export interface DecryptedPasswordHistory {
  password: string;
  lastUsedDate: string;
}

export interface DecryptedAttachment {
  id: string;
  fileName: string;
  sizeName: string;
  sizeBytes?: number | null;
  hasKey: boolean;
}

export interface VaultItem {
  id: string;
  organizationId?: string | null;
  folderId?: string | null;
  collectionIds: string[];
  cipherType: CipherType;
  name: string;
  notes: string;
  favorite: boolean;
  reprompt: boolean;
  login?: DecryptedLogin | null;
  card?: DecryptedCard | null;
  identity?: DecryptedIdentity | null;
  sshKey?: DecryptedSshKey | null;
  fields: DecryptedField[];
  passwordHistory: DecryptedPasswordHistory[];
  attachments: DecryptedAttachment[];
  creationDate?: string | null;
  revisionDate?: string | null;
  localVersion?: number;
  deletedDate?: string | null;
  archivedDate?: string | null;
}

export interface VaultFolder {
  id: string;
  name: string;
}

export interface VaultOrganization {
  id: string;
  name: string;
}

export interface VaultCollection {
  id: string;
  organizationId: string;
  name: string;
}

export interface VaultSend {
  id: string;
  accessId: string;
  sendType: number; // 0=Text, 1=File
  name: string;
  notes: string;
  text: string;
  hidden: boolean;
  fileName?: string | null;
  fileSize?: string | null;
  disabled: boolean;
  hideEmail: boolean;
  accessCount: number;
  maxAccessCount?: number | null;
  deletionDate: string;
  hasPassword: boolean;
  shareUrl: string;
}

export interface ServerConfig {
  preset: 'us' | 'eu' | 'custom';
  baseUrl?: string | null;
}

export interface KdfConfig {
  kdf: number;
  kdfIterations: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
}

export interface AccountMetadata {
  userId: string;
  email: string;
  name: string;
  server: ServerConfig;
  isDemo: boolean;
  lastSync?: number | null;
  kdf: KdfConfig;
  deviceId: string;
  serverVersion?: string | null;
}

export interface AccountSummary {
  id: string;
  email: string;
  name: string;
  serverLabel: string;
  isDemo: boolean;
  isActive: boolean;
  biometricEnabled: boolean;
  pinEnabled: boolean;
  itemCount: number;
}

export interface SyncStatus {
  state: 'synced' | 'syncing' | 'pending' | 'needs_attention' | 'offline' | 'error';
  pendingCount: number;
  realtimeConnected: boolean;
  lastSync?: number | null;
  lastError?: string | null;
}

export interface VaultItemSummary extends Pick<VaultItem,
  'id' | 'name' | 'folderId' | 'organizationId' | 'collectionIds' | 'cipherType' | 'favorite' |
  'reprompt' | 'revisionDate' | 'deletedDate' | 'archivedDate'> {
  subtitle: string;
  // Only template IDs and schema definitions are sent in these two fields.
  fields: Array<{name: string; value: string}>;
  notes: string;
  login?: {username: string; uris: string[]; hasPassword: boolean; hasTotp: boolean; hasPasskey: boolean} | null;
}

export interface UnconfirmedWriteMarker {
  id: string;
  accountId: string;
  opKind: string;
  targetId?: string | null;
  createdAt: number;
}

export interface UnconfirmedPendingOp {
  seq: number;
  opType: string;
  targetId?: string | null;
  itemName?: string | null;
  dependentEditCount: number;
  createdAt: number;
  attempts: number;
  stateVersion: number;
  decisionToken: string;
  lastError: string;
}

export interface RemoteCreateCandidate {
  id: string;
  name: string;
  subtitle: string;
  website?: string | null;
  folderName?: string | null;
  revisionDate?: string | null;
  creationDate?: string | null;
  exactMatch: boolean;
  matchReason?: string;
}

export interface UnconfirmedCreateCheckResult {
  seq: number;
  attempts: number;
  stateVersion: number;
  decisionToken: string;
  opType: string;
  targetId: string;
  localName: string;
  dependentEditCount: number;
  status: 'not_found' | 'matched' | 'ambiguous';
  candidates: RemoteCreateCandidate[];
}

export interface ResolveUnconfirmedOpOptions {
  matchedRemoteId?: string;
  matchedRemoteRevision?: string;
  expectedAttempts?: number;
  expectedDecisionToken?: string;
}

export interface VaultSnapshot {
  readOnly?: boolean;
  hasPremium?: boolean;
  encryptionVersion?: 1 | 2;
  serverVersion?: string | null;
  v2Create?: boolean;
  v2Read?: boolean;
  v2Write?: boolean;
  partialDecryptCount?: number;
  decryptWarnings?: string[];
  unconfirmedWrites?: UnconfirmedWriteMarker[];
  unconfirmedPendingOps?: UnconfirmedPendingOp[];
  accountId: string | null;

  idChanges?: Record<string, string>;
  status: 'logged_out' | 'locked' | 'unlocked';
  account: AccountMetadata | null;
  accounts: AccountSummary[];
  items: VaultItemSummary[];
  trashedItems: VaultItemSummary[];
  folders: VaultFolder[];
  organizations: VaultOrganization[];
  collections: VaultCollection[];
  sendCount: number;
  biometricEnabled: boolean;
  pinEnabled: boolean;
  syncStatus: SyncStatus;
  dbPath: string;
  sshAgent: {
    enabled: boolean;
    endpoint: string;
  };
}

export interface AuthChallenge {
  kind: 'two_factor' | 'new_device';
  providers: number[];
  providers2: Record<string, unknown>;
}

export interface AuthRequestState {
  id: string;
  accessCode: string;
  fingerprintPhrase: string;
  privateKeyPem: string;
  approved?: boolean | null;
}

export interface WatchtowerIssue {
  itemId: string;
  itemName: string;
  severity: 'High' | 'Medium' | 'Low';
  kind: string;
  message: string;
}

export interface WatchtowerReport {
  score: number;
  totalLogins: number;
  weakCount: number;
  reusedCount: number;
  unsecuredHttpCount: number;
  missing2faCount: number;
  expiringCardsCount: number;
  breachedCount: number;
  issues: WatchtowerIssue[];
}

export interface SshSignApprovalRequest {
  requestId: string;
  keyName: string;
  fingerprint: string;
  algorithm: string;
  peer_pid?: number | null;
  peerPid?: number | null;
  peer_process?: string | null;
  peerProcess?: string | null;
}

export interface IncomingAuthRequest {
  id: string;
  publicKey: string;
  requestDeviceType: string;
  requestIpAddress: string;
  creationDate: string;
  fingerprintPhrase: string;
}

export interface TotpResult {
  code: string;
  formatted: string;
  remainingSecs: number;
  period: number;
  progress: number;
}

export interface BiometricAvailability {
  available: boolean;
  label: string;
  reason?: string | null;
}

import type { LanguagePreference, ResolvedLocale } from '@asterwarden/shared';

export type ApprovalSoundPreset = 'soft_chime' | 'water_drop' | 'subtle_tap' | 'off';

export interface AppShellPrefs {
  autoLaunch: boolean;
  closeToTray: boolean;
  lockOnSleep: boolean;
  autoLockMins?: number;
  clipboardClearSecs?: number;
  hardwareAcceleration: boolean;
  globalHotkey: string;
  language?: LanguagePreference;
  resolvedLocale?: ResolvedLocale;
  theme?: ThemePreference;
  autoCheckUpdates?: boolean;
  skippedUpdateVersion?: string;
  approvalSound?: ApprovalSoundPreset;
  showFavicons?: boolean;
}

export interface CliInstallStatus {
  available: boolean;
  binaryPath: string;
  installedInPath: boolean;
  installTarget: string;
  platform: string;
}

export interface DesktopVersionInfo {
  appVersion: string;
  coreVersion: string;
  protocolSupport: string;
  platform: string;
  arch: string;
}

export interface DesktopUpdateState {
  status:
    | 'idle'
    | 'checking'
    | 'available'
    | 'up_to_date'
    | 'downloading'
    | 'verifying'
    | 'ready'
    | 'error';
  currentVersion: string;
  latestVersion: string | null;
  coreVersion: string;
  pubDate: string | null;
  releaseUrl: string | null;
  notesZh: string;
  notesEn: string;
  notesByLocale?: Record<string, string>;
  assetUrl: string | null;
  assetSha256: string | null;
  hasUpdate: boolean;
  skipped: boolean;
  progress: number;
  downloadedBytes: number;
  totalBytes: number;
  downloadedPath: string | null;
  checkedAt: string | null;
  error: string | null;
}

export type ThemePreference = 'system' | 'dark' | 'light';

declare global {
  interface Window {
    asterwarden: {
      invoke: <T = unknown>(method: string, params?: Record<string, unknown>) => Promise<T>;
      inspectUnconfirmedCreate: (seq: number) => Promise<UnconfirmedCreateCheckResult>;
      resolveUnconfirmedOp: (
        seq: number,
        discard: boolean,
        options?: ResolveUnconfirmedOpOptions,
      ) => Promise<VaultSnapshot>;
      onEngineEvent: (listener: (payload: { event: string; data: unknown }) => void) => () => void;
      onSystemThemeChange: (listener: (isDark: boolean) => void) => () => void;
      onThemePrefChange?: (
        listener: (payload: { pref: ThemePreference; isDark: boolean }) => void,
      ) => () => void;
      onLanguageChange: (
        listener: (payload: { pref: LanguagePreference; locale: ResolvedLocale }) => void,
      ) => () => void;
      onOpenQuickAccess: (listener: () => void) => () => void;
      onApprovalSoundChange: (listener: (preset: ApprovalSoundPreset) => void) => () => void;
      getSystemTheme: () => Promise<boolean>;
      setWindowTheme: (mode: ThemePreference) => Promise<boolean>;
      getAppPrefs: () => Promise<AppShellPrefs>;
      setAppPrefs: (
        prefs: Partial<AppShellPrefs>,
      ) => Promise<{ ok: boolean; error?: string; resolvedLocale?: ResolvedLocale }>;
      relaunchApp: () => Promise<void>;
      platform?: string;
      windowMinimize?: () => Promise<void>;
      windowToggleMaximize?: () => Promise<boolean>;
      windowClose?: () => Promise<void>;
      windowIsMaximized?: () => Promise<boolean>;
      onWindowMaximizedChange?: (listener: (maximized: boolean) => void) => () => void;
      getCliStatus: () => Promise<CliInstallStatus>;
      installCli: () => Promise<{ ok: boolean; status: CliInstallStatus; error?: string }>;
      uninstallCli: () => Promise<{ ok: boolean; status: CliInstallStatus; error?: string }>;
      getVersionInfo: () => Promise<DesktopVersionInfo>;
      getUpdateState: () => Promise<DesktopUpdateState>;
      checkForUpdates: () => Promise<DesktopUpdateState>;
      downloadAndInstallUpdate: () => Promise<{ ok: boolean; state: DesktopUpdateState; error?: string }>;
      skipUpdateVersion: (version: string) => Promise<DesktopUpdateState>;
      onUpdateState: (listener: (state: DesktopUpdateState) => void) => () => void;
      pickFile: (options?: {
        title?: string;
        filters?: { name: string; extensions: string[] }[];
      }) => Promise<string | null>;
      pickSaveFile: (options?: { title?: string; defaultPath?: string }) => Promise<string | null>;
      saveSshPublicKey: (defaultFilename: string, content: string) => Promise<{ path: string } | null>;
      openExternal: (url: string) => Promise<void>;
      hideQuickAccess: () => Promise<void>;
      showMainWindow: (selectItemId?: string) => Promise<void>;
      onSelectItem: (listener: (itemId: string) => void) => () => void;
    };
  }
}

export function itemSubtitle(item: VaultItem | VaultItemSummary, locale: ResolvedLocale = 'zh-CN'): string {
  const L = (zh: string, en: string) => translatePair(locale, zh, en);
  const typeLabel: Record<CipherType, string> = {
    Login: L('登录账号', 'Login'),
    Card: L('银行卡', 'Card'),
    SecureNote: L('安全笔记', 'Secure Note'),
    Identity: L('身份资料', 'Identity'),
    SshKey: L('SSH 密钥', 'SSH Key'),
  };
  if ('subtitle' in item) {
    if (item.reprompt) return L('需验证主密码', 'Verification required');
    if (item.subtitle) return item.subtitle;
    return typeLabel[item.cipherType];
  }
  switch (item.cipherType) {
    case 'Login':
      return item.login?.username || item.login?.uris?.[0] || typeLabel.Login;
    case 'Card': {
      const digits = (item.card?.number || '').replace(/\D/g, '');
      const last4 = digits.slice(-4);
      const fallback = typeLabel.Card;
      return last4 ? `${item.card?.brand || fallback} · •••• ${last4}` : item.card?.brand || fallback;
    }
    case 'Identity':
      return (
        item.identity?.email ||
        `${item.identity?.firstName || ''} ${item.identity?.lastName || ''}`.trim() ||
        typeLabel.Identity
      );
    case 'SecureNote':
      return item.notes.split('\n')[0] || typeLabel.SecureNote;
    case 'SshKey':
      return item.sshKey?.keyFingerprint || item.sshKey?.publicKey?.slice(0, 32) || typeLabel.SshKey;
  }
}

export const IS_MAC =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);

export const MOD_KEY = IS_MAC ? 'Command' : 'Ctrl';
export const MOD_SHORT = IS_MAC ? '⌘' : 'Ctrl';

export function formatShortcut(accel: string): string {
  return accel
    .replace(/CommandOrControl|CmdOrCtrl/gi, IS_MAC ? 'Command' : 'Ctrl')
    .replace(/\bCommand\b/gi, IS_MAC ? 'Command' : 'Ctrl')
    .replace(/\bCtrl\b/gi, IS_MAC ? 'Command' : 'Ctrl')
    .split('+')
    .map((s) => s.trim())
    .filter(Boolean)
    .join(' + ');
}

export function formatLocalTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 19).replace('T', ' ');
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
