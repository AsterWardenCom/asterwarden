// Bitwarden Official Protocol & Client Data Types

export enum KdfType {
  PBKDF2_SHA256 = 0,
  Argon2id = 1,
}

export enum EncryptionType {
  AesCbc256_B64 = 0,
  AesCbc128_HmacSha256_B64 = 1,
  AesCbc256_HmacSha256_B64 = 2,
  Rsa2048_OaepSha256_B64 = 3,
  Rsa2048_OaepSha1_B64 = 4,
  Rsa2048_OaepSha256_HmacSha256_B64 = 5,
  Rsa2048_OaepSha1_HmacSha256_B64 = 6,
}

export enum CipherType {
  Login = 1,
  SecureNote = 2,
  Card = 3,
  Identity = 4,
  SshKey = 5,
}

export enum SendType {
  Text = 0,
  File = 1,
}

export interface RawSend {
  id: string;
  accessId: string;
  type: SendType;
  name: string;
  notes?: string | null;
  key: string;
  text?: { text?: string | null; hidden?: boolean } | null;
  file?: { id?: string; fileName?: string | null; size?: string; sizeName?: string } | null;
  accessCount?: number;
  maxAccessCount?: number | null;
  deletionDate: string;
  expirationDate?: string | null;
  password?: string | null;
  disabled?: boolean;
  hideEmail?: boolean;
}

export interface VaultSend {
  id: string;
  accessId: string;
  type: SendType;
  name: string;
  notes: string;
  text: string;
  hidden: boolean;
  fileName: string;
  fileSizeName: string;
  accessCount: number;
  maxAccessCount: number | null;
  deletionDate: string;
  expirationDate: string | null;
  hasPassword: boolean;
  disabled: boolean;
  hideEmail: boolean;
  shareUrl: string;
}

export interface RawFido2Credential {
  credentialId?: string | null;
  keyType?: string | null;
  keyAlgorithm?: string | null;
  keyCurve?: string | null;
  keyValue?: string | null;
  rpId?: string | null;
  userHandle?: string | null;
  userName?: string | null;
  counter?: string | null;
  rpName?: string | null;
  userDisplayName?: string | null;
  discoverable?: string | null;
  creationDate?: string | null;
}

export interface DecryptedFido2CredentialView {
  credentialId: string;
  keyType: string;
  keyAlgorithm: string;
  keyCurve: string;
  keyValue: string;
  rpId: string;
  userHandle: string;
  userName: string;
  counter: string;
  rpName: string;
  userDisplayName: string;
  discoverable: string;
  creationDate: string;
}

export enum FieldType {
  Text = 0,
  Hidden = 1,
  Boolean = 2,
  Linked = 3,
}

export enum UriMatchType {
  Domain = 0,
  Host = 1,
  StartsWith = 2,
  Exact = 3,
  RegularExpression = 4,
  Never = 5,
}

export enum TwoFactorProviderType {
  Authenticator = 0,
  Email = 1,
  Duo = 2,
  YubiKey = 3,
  U2f = 4,
  Remember = 5,
  OrganizationDuo = 6,
  WebAuthn = 7,
}

export type ServerPreset = 'us' | 'eu' | 'custom';

export interface ServerConfig {
  preset: ServerPreset;
  baseUrl?: string; // for custom self-hosted / Vaultwarden
}

export interface ResolvedEndpoints {
  webVault: string;
  api: string;
  identity: string;
  icons: string;
}

export interface PreloginResponse {
  kdf: KdfType;
  kdfIterations: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
}

export interface KdfConfig {
  kdf: KdfType;
  kdfIterations: number;
  kdfMemory?: number;
  kdfParallelism?: number;
}

export interface TokenSuccessResponse {
  access_token: string;
  expires_in: number;
  token_type: string;
  refresh_token?: string;
  Key?: string;
  PrivateKey?: string;
  Kdf?: KdfType;
  KdfIterations?: number;
  KdfMemory?: number | null;
  KdfParallelism?: number | null;
  ForcePasswordReset?: boolean;
  ResetMasterPassword?: boolean;
  TwoFactorToken?: string;
  MasterPasswordPolicy?: Record<string, unknown>;
  UserDecryptionOptions?: Record<string, unknown>;
}

export interface TwoFactorRequiredError {
  kind: 'two_factor';
  providers: TwoFactorProviderType[];
  providers2: Record<string, Record<string, unknown> | null>;
  errorDescription?: string;
}

export interface NewDeviceVerificationError {
  kind: 'new_device';
  message: string;
}

// Raw encrypted API DTOs from Bitwarden /api/sync
export interface RawLoginUri {
  uri: string | null;
  match?: UriMatchType | null;
}

export interface RawLogin {
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  uris?: RawLoginUri[] | null;
  passwordRevisionDate?: string | null;
  fido2Credentials?: RawFido2Credential[] | null;
}

export interface RawCard {
  cardholderName?: string | null;
  brand?: string | null;
  number?: string | null;
  expMonth?: string | null;
  expYear?: string | null;
  code?: string | null;
}

export interface RawIdentity {
  title?: string | null;
  firstName?: string | null;
  middleName?: string | null;
  lastName?: string | null;
  address1?: string | null;
  address2?: string | null;
  address3?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  ssn?: string | null;
  username?: string | null;
  passportNumber?: string | null;
  licenseNumber?: string | null;
}

export interface RawSecureNote {
  type: number;
}

export interface RawSshKey {
  privateKey?: string | null;
  publicKey?: string | null;
  keyFingerprint?: string | null;
}

export interface RawAttachment {
  id: string;
  fileName?: string | null;
  size?: string | number | null;
  sizeName?: string | null;
  key?: string | null;
  url?: string | null;
}

export interface RawPasswordHistory {
  password?: string | null;
  lastUsedDate?: string | null;
}

export interface RawField {
  name?: string | null;
  value?: string | null;
  type: FieldType;
  linkedId?: number | null;
}

export interface RawCipher {
  id: string;
  organizationId?: string | null;
  folderId?: string | null;
  type: CipherType;
  name: string;
  notes?: string | null;
  favorite: boolean;
  reprompt?: number;
  key?: string | null;
  login?: RawLogin | null;
  card?: RawCard | null;
  identity?: RawIdentity | null;
  secureNote?: RawSecureNote | null;
  sshKey?: RawSshKey | null;
  fields?: RawField[] | null;
  passwordHistory?: RawPasswordHistory[] | null;
  attachments?: RawAttachment[] | null;
  collectionIds?: string[] | null;
  data?: string | null;
  encryptedFor?: string | null;
  revisionDate?: string;
  creationDate?: string;
  deletedDate?: string | null;
  archivedDate?: string | null;
  edit?: boolean;
  viewPassword?: boolean;
  organizationUseTotp?: boolean;
  [extraKey: string]: unknown;
}

export interface V2AccountKeys {
  publicKeyEncryptionKeyPair: {
    wrappedPrivateKey: string;
    publicKey: string;
    signedPublicKey: string;
  };
  signatureKeyPair: {
    wrappedSigningKey: string;
    verifyingKey: string;
  };
  securityState: {
    securityState: string;
    securityVersion: number;
  };
}

export interface V2Cipher {
  id: string;
  type: number;
  key: string;
  data: string;
  favorite?: boolean;
  reprompt?: number;
  folderId?: string | null;
  creationDate?: string | null;
  revisionDate?: string | null;
  deletedDate?: string | null;
  archivedDate?: string | null;
  edit?: boolean;
  viewPassword?: boolean;
  attachments?: RawAttachment[] | null;
}

export interface RawFolder {
  id: string;
  name: string;
  revisionDate?: string;
}

export interface RawOrganization {
  id: string;
  name: string;
  key?: string | null;
  status: number;
  enabled: boolean;
}

export interface RawProfile {
  id: string;
  name?: string | null;
  email: string;
  emailVerified?: boolean;
  premium?: boolean;
  premiumFromOrganization?: boolean;
  key: string;
  privateKey?: string | null;
  accountKeys?: V2AccountKeys | null;
  organizations?: RawOrganization[] | null;
}

export interface SyncResponse {
  profile: RawProfile;
  folders: RawFolder[];
  ciphers: RawCipher[];
  sends?: RawSend[];
  collections?: Array<{
    id: string;
    organizationId: string;
    name: string;
  }>;
}

// Decrypted View Models (in-memory only, NEVER written to chrome.storage.local)
export interface DecryptedLoginUri {
  uri: string;
  match: UriMatchType | null;
}

export interface DecryptedLogin {
  username: string;
  password: string;
  totp: string;
  uris: DecryptedLoginUri[];
  passwordRevisionDate?: string | null;
  hasPasskey?: boolean;
  fido2Credentials?: DecryptedFido2CredentialView[];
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
  address1: string;
  address2: string;
  address3: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
  company: string;
  email: string;
  phone: string;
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

export interface DecryptedAttachment {
  id: string;
  fileName: string;
  sizeName: string;
  sizeBytes?: number | null;
  hasKey: boolean;
}

export interface DecryptedPasswordHistory {
  password: string;
  lastUsedDate: string;
}

export interface DecryptedField {
  name: string;
  value: string;
  type: FieldType;
  linkedId?: number | null;
}

export interface VaultItem {
  id: string;
  organizationId: string | null;
  folderId: string | null;
  collectionIds?: string[];
  type: CipherType;
  name: string;
  notes: string;
  favorite: boolean;
  reprompt: number;
  login?: DecryptedLogin;
  card?: DecryptedCard;
  identity?: DecryptedIdentity;
  sshKey?: DecryptedSshKey;
  fields: DecryptedField[];
  passwordHistory?: DecryptedPasswordHistory[];
  attachments?: DecryptedAttachment[];
  revisionDate?: string;
  creationDate?: string;
  deletedDate?: string | null;
  archivedDate?: string | null;
  edit: boolean;
  viewPassword: boolean;
  /** Preserves whether item used a per-cipher key */
  hasCipherKey?: boolean;
  /** True when sensitive fields were stripped in background pending Master Password Reprompt */
  repromptRedacted?: boolean;
  /** True when a V2 item cannot be safely edited in the extension (e.g. legacy-keyed attachment item) */
  v2WebEditRequired?: boolean;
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

export interface AccountInfo {
  userId: string;
  email: string;
  name: string;
  server: ServerConfig;
  isDemo: boolean;
  lastSync: number | null;
  lastRevisionDate?: number | null;
  kdf: KdfConfig;
  isV2?: boolean;
  userKeyId?: string | null;
  serverVersion?: string | null;
}

export type ThemeMode = 'system' | 'light' | 'dark';
export type LanguagePreference = 'auto' | 'zh-CN' | 'zh-TW' | 'en' | 'ja' | 'ko' | 'es' | 'fr' | 'de';

export interface UserSettings {
  theme: ThemeMode;
  language?: LanguagePreference;
  autoLockMinutes: number; // -1 = immediate on popup close, 5/15/30/60/120/240, 0 = unlimited (until browser close)
  clipboardClearSeconds: number; // 0 = off, 15, 30, 60
  inlineAutofill: boolean;
  passkeyAutofill: boolean;
  showBadgeCount: boolean;
  showFavicons: boolean;
  saveLoginPrompt: boolean;
  syncWithDesktop?: boolean;
  requireBiometricForDesktopSync?: boolean;
  blockedDomains?: string[];
}

export const DEFAULT_SETTINGS: UserSettings = {
  theme: 'system',
  language: 'auto',
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  inlineAutofill: true,
  passkeyAutofill: true,
  showBadgeCount: true,
  showFavicons: true,
  saveLoginPrompt: true,
  syncWithDesktop: true,
  requireBiometricForDesktopSync: true,
  blockedDomains: [],
};

export interface IncomingAuthRequest {
  id: string;
  publicKey: string;
  requestDeviceType: string;
  requestIpAddress: string;
  creationDate: string;
  fingerprintPhrase: string;
}

export interface StoredAccountSummary {
  id: string;
  email: string;
  name: string;
  server: ServerConfig;
  isV2?: boolean;
  isActive: boolean;
}

export interface DesktopAccountHint {
  email: string;
  name?: string;
  server: ServerConfig;
  status: 'logged_out' | 'locked' | 'unlocked';
  isV2?: boolean;
}

export interface SaveItemOptions {
  expectedRevisionDate?: string | null;
  expectedAccountKey?: string | null;
}

export interface ItemDetailResult {
  requiresReprompt: boolean;
  item: VaultItem;
}

export interface UnconfirmedCreateRecord {
  opId: string;
  kind: 'create_folder' | 'create_item';
  accountKey: string;
  createdAt: number;
  name: string;
  status: 'pending' | 'unconfirmed';
}

export interface PopupSyncStatus {
  stateVersion: number;
  activeAccountKey: string;
  status: 'logged_out' | 'locked' | 'unlocked';
  isLocked: boolean;
  isLoggedIn: boolean;
  isV2: boolean;
  accountCount: number;
  unconfirmedCount: number;
  desktopAccount: DesktopAccountHint | null;
}

export interface VaultStateSnapshot {
  status: 'logged_out' | 'locked' | 'unlocked';
  account: AccountInfo | null;
  accounts?: StoredAccountSummary[];
  desktopAccount?: DesktopAccountHint | null;
  items: VaultItem[];
  trashedItems: VaultItem[];
  folders: VaultFolder[];
  organizations: VaultOrganization[];
  collections: VaultCollection[];
  sends: VaultSend[];
  settings: UserSettings;
  iconBaseUrl: string;
  hasPremium?: boolean;
  pinEnabled?: boolean;
  isV2?: boolean;
  encryptionVersion?: 1 | 2;
  serverVersion?: string | null;
  partialDecryptCount?: number;
  decryptWarnings?: string[];
  stateVersion?: number;
  activeAccountKey?: string;
  unconfirmedOps?: UnconfirmedCreateRecord[];
}
