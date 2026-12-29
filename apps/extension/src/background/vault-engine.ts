/**
 * AsterWarden Core Vault Engine
 *
 * Security Invariants:
 * 1. Persistent storage ONLY stores encrypted ciphertext (SyncResponse + protectedUserKey) and non-secret metadata.
 * 2. Decrypted UserKey lives ONLY in volatile RAM session storage (chrome.storage.session, TRUSTED_CONTEXTS).
 * 3. Master Password is NEVER stored anywhere.
 * 4. Locking or Auto-Lock alarm immediately wipes UserKey and zeroizes in-memory buffers.
 */

import {
  createCipherApi,
  createFileSendApi,
  createFolderApi,
  createOrgCipherApi,
  createSendApi,
  deleteAttachmentApi,
  deleteFolderApi,
  deleteSendApi,
  downloadBinaryUrlApi,
  fetchServerVersion,
  getAccountRevisionDate,
  getAttachmentDownloadInfoApi,
  getCipherApi,
  listPendingAuthRequestsApi,
  listSendsApi,
  loginWithPassword,
  normalizeServerKey,
  prelogin,
  refreshAccessToken,
  renameFolderApi,
  resolveEndpoints,
  respondAuthRequestApi,
  restoreCipherApi,
  sendEmail2faLogin,
  shareCipherApi,
  softDeleteCipherApi,
  setArchiveApi,
  syncVault,
  updateCipherApi,
  updateCipherCollectionsApi,
  uploadAttachmentApi,
  v2RequestApi,
} from '../core/api';
import {
  V2ContentBlob,
  V2Session,
  bindV2Login,
  decryptV2Attachment,
  encapsulateUserKeyForAuthRequest,
  encryptV2Attachment,
  isV2SyncResponse,
  mergeItemIntoV2Content,
} from '../core/v2-crypto';
import {
  KeyRing,
  decryptSyncVault,
  encryptCipherRequest,
  encryptFido2Credential,
} from '../core/cipher-mapper';
import {
  SymmetricCryptoKey,
  computeAuthFingerprintPhrase,
  decryptToBytes,
  decryptToString,
  decryptUserKey,
  encryptBytes,
  encryptString,
  fromBase64,
  generateSymmetricKey,
  hashMasterPassword,
  makeMasterKey,
  makeSymmetricKeyFromBytes,
  rsaOaepSha1Encrypt,
  stretchMasterKey,
  toBase64,
  unwrapBytesWithPin,
  wrapBytesWithPin,
  zeroize,
} from '../core/crypto';
import {
  DEMO_EMAIL,
  DEMO_KDF,
  createEncryptedDemoVault,
} from '../core/demo-vault';
import {
  CreatedPasskeyAttestation,
  SignedPasskeyAssertion,
  createVaultPasskeyCredential,
  isValidRpIdForHost,
  parseBitwardenCredentialId,
  signVaultPasskeyAssertion,
} from '../core/passkey-crypto';
import {
  decryptBinaryBuffer,
  decryptSendWithSeed,
  encryptBinaryBuffer,
  encryptNewFileSend,
  encryptNewTextSend,
} from '../core/send-crypto';
import { generateTotp } from '../core/totp';
import {
  AccountInfo,
  CipherType,
  DEFAULT_SETTINGS,
  IncomingAuthRequest,
  ItemDetailResult,
  NewDeviceVerificationError,
  PopupSyncStatus,
  RawAttachment,
  RawCipher,
  RawSend,
  SaveItemOptions,
  SendType,
  ServerConfig,
  StoredAccountSummary,
  SyncResponse,
  TwoFactorProviderType,
  TwoFactorRequiredError,
  UnconfirmedCreateRecord,
  UriMatchType,
  UserSettings,
  V2Cipher,
  VaultCollection,
  VaultFolder,
  VaultItem,
  VaultOrganization,
  VaultSend,
  VaultStateSnapshot,
} from '../core/types';
import { getDisplayHost, isUriMatch, matchItemsForUrl } from '../core/uri-match';
import { uint8ArrayToBase64Url } from '../core/webauthn-helper';
import {
  CreateFileSendPayload,
  CreateTextSendPayload,
  FillPayload,
  InlineMatchSummary,
  PasskeyCreateCandidate,
  PasskeyCreateQueryResult,
  PasskeyMatchSummary,
} from '../shared/messages';

const KEYS = {
  ACCOUNT: 'aw_account',
  TOKENS: 'aw_tokens',
  PROTECTED_KEY: 'aw_protected_key',
  ENCRYPTED_SYNC: 'aw_encrypted_sync',
  ACCOUNT_PROFILES: 'aw_account_profiles',
  UNCONFIRMED_OPS: 'aw_unconfirmed_ops',
  SETTINGS: 'aw_settings',
  DEVICE_ID: 'aw_device_id',
  TWO_FACTOR_TOKENS: 'aw_two_factor_tokens',
  PIN_CONFIGS: 'aw_pin_configs',
  SESSION_USER_KEY: 'aw_session_user_key_b64',
  SESSION_V2_KEY: 'aw_session_v2_key_b64',
} as const;

const MAX_PIN_ATTEMPTS = 5;

interface StoredPinConfig {
  wrappedKey: string;
  salt: string;
  failedAttempts: number;
  isV2: boolean;
}

const REPROMPT_AUTH_TTL_MS = 5 * 60_000;

interface RepromptAuthorization {
  accountKey: string;
  itemId: string;
  revisionDate: string | null;
  authorizedAt: number;
}

function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function attachmentsPreserved(
  before: RawAttachment[] | null | undefined,
  after: RawAttachment[] | null | undefined
): boolean {
  if (!before || before.length === 0) return true;
  if (!after || after.length !== before.length) return false;
  return before.every((b, idx) => {
    const a = after[idx];
    return (
      a.id === b.id &&
      (a.fileName ?? null) === (b.fileName ?? null) &&
      String(a.size ?? '') === String(b.size ?? '') &&
      (a.sizeName ?? null) === (b.sizeName ?? null) &&
      (a.key ?? null) === (b.key ?? null)
    );
  });
}

export function sanitizeItemForUi(item: VaultItem): VaultItem {
  if (!item.login?.fido2Credentials?.length) {
    return item;
  }
  return {
    ...item,
    login: {
      ...item.login,
      hasPasskey: item.login.hasPasskey ?? item.login.fido2Credentials.length > 0,
      fido2Credentials: item.login.fido2Credentials.map((cred) => ({
        ...cred,
        keyValue: '',
      })),
    },
  };
}

export function redactRepromptItem(item: VaultItem): VaultItem {
  if ((item.reprompt ?? 0) <= 0) return item;
  return {
    ...item,
    notes: '',
    passwordHistory: [],
    repromptRedacted: true,
    login: item.login
      ? {
          ...item.login,
          password: '',
          totp: '',
          fido2Credentials: [],
        }
      : undefined,
    card: item.card
      ? {
          ...item.card,
          number: '',
          code: '',
        }
      : undefined,
    identity: item.identity
      ? {
          ...item.identity,
          email: '',
          phone: '',
          address1: '',
          address2: '',
          address3: '',
          city: '',
          state: '',
          postalCode: '',
          country: '',
          ssn: '',
          passportNumber: '',
          licenseNumber: '',
        }
      : undefined,
    sshKey: item.sshKey
      ? {
          ...item.sshKey,
          privateKey: '',
        }
      : undefined,
    fields: (item.fields || []).map((f) =>
      f.name.startsWith('aw:') ? { ...f } : { ...f, value: '' }
    ),
  };
}

interface StoredProfileRecord {
  id: string;
  account: AccountInfo;
  tokens?: StoredTokens;
  protectedKey: string;
  encryptedSync: SyncResponse;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function sameV2RawCipher(a: RawCipher | undefined, b: RawCipher | undefined): boolean {
  if (!a || !b) return false;
  return (
    a.id === b.id &&
    a.type === b.type &&
    (a.key ?? null) === (b.key ?? null) &&
    (a.data ?? null) === (b.data ?? null) &&
    Boolean(a.favorite) === Boolean(b.favorite) &&
    (a.reprompt ?? 0) === (b.reprompt ?? 0) &&
    (a.folderId ?? null) === (b.folderId ?? null) &&
    (a.revisionDate ?? null) === (b.revisionDate ?? null) &&
    (a.deletedDate ?? null) === (b.deletedDate ?? null) &&
    (a.archivedDate ?? null) === (b.archivedDate ?? null)
  );
}

function sameRawFolder(
  a: { id: string; name: string; revisionDate?: string } | undefined,
  b: { id: string; name: string; revisionDate?: string } | undefined
): boolean {
  if (!a || !b) return false;
  return a.id === b.id && a.name === b.name && (a.revisionDate ?? null) === (b.revisionDate ?? null);
}

interface StoredTokens {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
}

export interface StorageAdapter {
  localGet<T>(key: string): Promise<T | undefined>;
  localSet(key: string, value: unknown): Promise<void>;
  localRemove(keys: string[]): Promise<void>;
  sessionGet<T>(key: string): Promise<T | undefined>;
  sessionSet(key: string, value: unknown): Promise<void>;
  sessionRemove(keys: string[]): Promise<void>;
  onLockStateChange?: () => void;
  onActivity?: (autoLockMinutes: number) => void;
}

export interface MatchSummaryResult {
  status: 'logged_out' | 'locked' | 'unlocked';
  matches: InlineMatchSummary[];
  settings: UserSettings;
}

export class VaultEngine {
  private static readonly MAX_MATCH_SUMMARY_CACHE_ENTRIES = 128;
  private storage: StorageAdapter;
  private userKey: SymmetricCryptoKey | null = null;
  private v2Session: V2Session | null = null;
  private keyRing: KeyRing | null = null;
  private items: VaultItem[] = [];
  private trashedItems: VaultItem[] = [];
  private folders: VaultFolder[] = [];
  private organizations: VaultOrganization[] = [];
  private collections: VaultCollection[] = [];
  private sends: VaultSend[] = [];
  private encryptedSync: SyncResponse | null = null;
  private hydrated = false;
  private lastRevisionDate: number | null = null;
  private partialDecryptCount = 0;
  private decryptWarnings: string[] = [];
  private v2VaultSkippedCount = 0;
  private v2VaultDecryptWarnings: string[] = [];
  private v2SendSkippedCount = 0;
  private v2SendDecryptWarnings: string[] = [];
  private matchSummaryCache = new Map<string, MatchSummaryResult>();
  private matchSummaryInflight = new Map<string, Promise<MatchSummaryResult>>();
  private matchSummaryCacheGeneration = 0;
  private stateVersion = 1;
  private accountGeneration = 0;
  private cachedAccountCount: number | null = null;
  private cachedUnconfirmedOps: UnconfirmedCreateRecord[] | null = null;
  private activePendingOpIds = new Set<string>();
  private repromptAuthorizations = new Map<string, RepromptAuthorization>();

  getStateVersion(): number {
    return this.stateVersion;
  }

  private invalidateMatchSummaryCache(): void {
    this.matchSummaryCache.clear();
    this.matchSummaryInflight.clear();
    this.matchSummaryCacheGeneration++;
  }

  private notifyVaultStateChanged(): void {
    this.stateVersion += 1;
    this.invalidateMatchSummaryCache();
    this.storage.onLockStateChange?.();
  }

  private clearRepromptAuthorizations(): void {
    this.repromptAuthorizations.clear();
  }

  private repromptAuthKey(accountKey: string, itemId: string): string {
    return `${accountKey}::${itemId}`;
  }

  private isItemRepromptAuthorized(
    accountKey: string,
    itemId: string,
    revisionDate: string | null
  ): boolean {
    const key = this.repromptAuthKey(accountKey, itemId);
    const entry = this.repromptAuthorizations.get(key);
    if (!entry) return false;
    if (
      entry.accountKey !== accountKey ||
      entry.itemId !== itemId ||
      entry.revisionDate !== revisionDate ||
      Date.now() - entry.authorizedAt > REPROMPT_AUTH_TTL_MS
    ) {
      this.repromptAuthorizations.delete(key);
      return false;
    }
    return true;
  }

  private requireItemRepromptAuthorized(
    accountKey: string,
    itemId: string,
    revisionDate: string | null,
    errorMessage = 'REPROMPT_REQUIRED: 访问受保护项目前需要先验证主密码'
  ): void {
    if (!this.isItemRepromptAuthorized(accountKey, itemId, revisionDate)) {
      throw new Error(errorMessage);
    }
  }

  private pruneStaleRepromptAuthorizations(accountKey: string): void {
    const byId = new Map<string, string | null>();
    for (const i of this.items) byId.set(i.id, i.revisionDate ?? null);
    for (const i of this.trashedItems) byId.set(i.id, i.revisionDate ?? null);
    for (const [k, entry] of this.repromptAuthorizations.entries()) {
      if (entry.accountKey !== accountKey) {
        this.repromptAuthorizations.delete(k);
        continue;
      }
      if (!byId.has(entry.itemId) || byId.get(entry.itemId) !== entry.revisionDate) {
        this.repromptAuthorizations.delete(k);
      }
    }
  }

  private async loadUnconfirmedOps(): Promise<UnconfirmedCreateRecord[]> {
    if (this.cachedUnconfirmedOps !== null) {
      return this.cachedUnconfirmedOps;
    }
    const raw = (await this.storage.localGet<UnconfirmedCreateRecord[]>(KEYS.UNCONFIRMED_OPS)) || [];
    let mutated = false;
    const normalized: UnconfirmedCreateRecord[] = [];
    for (const rec of raw) {
      if (!rec || typeof rec.opId !== 'string' || typeof rec.accountKey !== 'string') continue;
      if (rec.status === 'pending' && !this.activePendingOpIds.has(rec.opId)) {
        normalized.push({ ...rec, status: 'unconfirmed' });
        mutated = true;
      } else {
        normalized.push(rec);
      }
    }
    this.cachedUnconfirmedOps = normalized;
    if (mutated) {
      await this.storage.localSet(KEYS.UNCONFIRMED_OPS, normalized);
    }
    return normalized;
  }

  private async saveUnconfirmedOps(ops: UnconfirmedCreateRecord[]): Promise<void> {
    this.cachedUnconfirmedOps = ops;
    await this.storage.localSet(KEYS.UNCONFIRMED_OPS, ops);
  }

  async getUnconfirmedOps(accountKey?: string): Promise<UnconfirmedCreateRecord[]> {
    const ops = await this.loadUnconfirmedOps();
    let targetKey = accountKey;
    if (!targetKey) {
      const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
      targetKey = account ? this.accountProfileKey(account.server, account.email) : '';
    }
    if (!targetKey) return [];
    return ops.filter((o) => o.accountKey === targetKey).map((o) => ({ ...o }));
  }

  async dismissUnconfirmedOp(opId: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const ops = await this.loadUnconfirmedOps();
    const next = ops.filter((o) => o.opId !== opId);
    this.activePendingOpIds.delete(opId);
    if (next.length !== ops.length) {
      await this.saveUnconfirmedOps(next);
      this.notifyVaultStateChanged();
    }
    return this.getState(false);
  }

  private async reconcileUnconfirmedOpsAfterSync(
    accountKey: string,
    syncStartedAt: number
  ): Promise<void> {
    const ops = await this.loadUnconfirmedOps();
    const next = ops.filter(
      (o) =>
        !(
          o.accountKey === accountKey &&
          o.status === 'unconfirmed' &&
          o.createdAt <= syncStartedAt
        )
    );
    if (next.length !== ops.length) {
      await this.saveUnconfirmedOps(next);
    }
  }

  private async beginTrackedCreate(
    accountKey: string,
    kind: 'create_folder' | 'create_item',
    name: string,
    redactName = false
  ): Promise<string> {
    const ops = await this.loadUnconfirmedOps();
    const blocking = ops.find((o) => o.accountKey === accountKey && o.kind === kind);
    if (blocking) {
      throw new Error('WRITE_UNCONFIRMED: 结果待确认，请先同步核对后再重试');
    }
    const opId = crypto.randomUUID();
    this.activePendingOpIds.add(opId);
    const next: UnconfirmedCreateRecord[] = [
      ...ops,
      {
        opId,
        kind,
        accountKey,
        createdAt: Date.now(),
        name: redactName ? '[Protected Item]' : name.trim().slice(0, 80),
        status: 'pending',
      },
    ];
    await this.saveUnconfirmedOps(next);
    this.stateVersion += 1;
    return opId;
  }

  private async completeTrackedCreate(opId: string): Promise<void> {
    this.activePendingOpIds.delete(opId);
    const ops = await this.loadUnconfirmedOps();
    const next = ops.filter((o) => o.opId !== opId);
    if (next.length !== ops.length) {
      await this.saveUnconfirmedOps(next);
    }
  }

  private async markTrackedCreateUnconfirmed(opId: string): Promise<void> {
    this.activePendingOpIds.delete(opId);
    const ops = await this.loadUnconfirmedOps();
    let changed = false;
    const next = ops.map((o) => {
      if (o.opId === opId) {
        changed = true;
        return { ...o, status: 'unconfirmed' as const };
      }
      return o;
    });
    if (changed) {
      await this.saveUnconfirmedOps(next);
      this.notifyVaultStateChanged();
    }
  }

  private isDefiniteClientRejection(err: unknown): boolean {
    if (!err || typeof err !== 'object') return false;
    const e = err as { status?: number; unconfirmed?: boolean; message?: string };
    if (e.unconfirmed) return false;
    if (typeof e.status === 'number') {
      return e.status >= 400 && e.status < 500 && e.status !== 408 && e.status !== 429;
    }
    return false;
  }

  private async commitActiveAccountSnapshot(params: {
    expectedAccountKey: string;
    expectedGeneration: number;
    account?: AccountInfo;
    tokens?: StoredTokens;
    protectedKey?: string;
    encryptedSync?: SyncResponse;
  }): Promise<void> {
    if (this.accountGeneration !== params.expectedGeneration) {
      throw new Error('账号会话已切换，已取消过期写入');
    }
    const currentAccount = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const currentKey = currentAccount
      ? this.accountProfileKey(currentAccount.server, currentAccount.email)
      : '';
    if (!currentAccount || currentKey !== params.expectedAccountKey) {
      throw new Error('账号会话已切换，已取消过期写入');
    }

    const nextAccount = params.account ?? currentAccount;
    const nextSync =
      params.encryptedSync ??
      this.encryptedSync ??
      (await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC));
    const nextProtectedKey =
      params.protectedKey ??
      (await this.storage.localGet<string>(KEYS.PROTECTED_KEY)) ??
      nextSync?.profile?.key ??
      '';
    const nextTokens =
      params.tokens !== undefined
        ? params.tokens
        : await this.storage.localGet<StoredTokens>(KEYS.TOKENS);

    if (params.account) {
      await this.storage.localSet(KEYS.ACCOUNT, nextAccount);
    }
    if (params.tokens !== undefined) {
      await this.storage.localSet(KEYS.TOKENS, params.tokens);
    }
    if (params.protectedKey !== undefined) {
      await this.storage.localSet(KEYS.PROTECTED_KEY, params.protectedKey);
    }
    if (params.encryptedSync !== undefined) {
      await this.storage.localSet(KEYS.ENCRYPTED_SYNC, params.encryptedSync);
    }

    if (!nextAccount.isDemo && nextSync && nextProtectedKey) {
      await this.saveProfileRecord(nextAccount, nextProtectedKey, nextSync, nextTokens);
    }
  }

  private cloneMatchSummaryResult(res: MatchSummaryResult): MatchSummaryResult {
    return {
      status: res.status,
      settings: {
        ...res.settings,
        blockedDomains: [...(res.settings.blockedDomains || [])],
      },
      matches: res.matches.map((m) => ({ ...m })),
    };
  }

  private resetPartialDecryptState(): void {
    this.v2VaultSkippedCount = 0;
    this.v2VaultDecryptWarnings = [];
    this.v2SendSkippedCount = 0;
    this.v2SendDecryptWarnings = [];
    this.partialDecryptCount = 0;
    this.decryptWarnings = [];
  }

  private syncPartialDecryptState(): void {
    this.partialDecryptCount = this.v2VaultSkippedCount + this.v2SendSkippedCount;
    this.decryptWarnings = [...this.v2VaultDecryptWarnings, ...this.v2SendDecryptWarnings];
  }

  constructor(storage: StorageAdapter) {
    this.storage = storage;
  }

  private isUnlocked(): boolean {
    return Boolean(this.userKey || this.v2Session);
  }

  private currentSessionToken(): object | null {
    return this.v2Session ?? this.userKey;
  }

  private getWebVaultBase(account: AccountInfo | null): string {
    if (!account || account.isDemo) return 'https://vault.bitwarden.com';
    try {
      return resolveEndpoints(account.server).webVault;
    } catch {
      return 'https://vault.bitwarden.com';
    }
  }

  private async decryptV2Sends(
    v2: V2Session,
    rawSends: RawSend[] | undefined,
    account: AccountInfo | null
  ): Promise<{ sends: VaultSend[]; skippedCount: number; warnings: string[] }> {
    const out: VaultSend[] = [];
    const warnings: string[] = [];
    let skippedCount = 0;
    const webBase = this.getWebVaultBase(account);
    for (const rs of rawSends || []) {
      try {
        const seed = await v2.decryptBytes(rs.key);
        out.push(await decryptSendWithSeed(rs, seed, webBase));
      } catch {
        skippedCount++;
        warnings.push('v2_send_decrypt_failed');
      }
    }
    return { sends: out, skippedCount, warnings };
  }

  private async ensureHydrated(): Promise<void> {
    if (
      this.hydrated &&
      (this.isUnlocked() ||
        (!(await this.storage.sessionGet<string>(KEYS.SESSION_USER_KEY)) &&
          !(await this.storage.sessionGet<string>(KEYS.SESSION_V2_KEY))))
    ) {
      return;
    }

    const sessionKeyB64 = await this.storage.sessionGet<string>(KEYS.SESSION_USER_KEY);
    const sessionV2B64 = await this.storage.sessionGet<string>(KEYS.SESSION_V2_KEY);
    const encSync = await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC);
    const account = (await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT)) ?? null;
    this.encryptedSync = encSync ?? null;
    await this.loadUnconfirmedOps();

    if (account?.isV2 || (encSync && isV2SyncResponse(encSync))) {
      if (sessionV2B64 && encSync && isV2SyncResponse(encSync)) {
        try {
          const v2 = V2Session.fromSerializedKey(fromBase64(sessionV2B64));
          await v2.verifyAccount(encSync, account?.userKeyId);
          const decrypted = await v2.decryptVault(encSync);
          this.v2Session = v2;
          this.userKey = null;
          this.keyRing = decrypted.orgKeys.size > 0
            ? { userKey: null, orgKeys: decrypted.orgKeys }
            : null;
          this.items = decrypted.items;
          this.trashedItems = decrypted.trashedItems;
          this.folders = decrypted.folders;
          this.organizations = decrypted.organizations;
          this.collections = decrypted.collections;
          const sendsRes = await this.decryptV2Sends(v2, encSync.sends, account);
          this.sends = sendsRes.sends;
          this.v2VaultSkippedCount = decrypted.skippedItemsCount;
          this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
          this.v2SendSkippedCount = sendsRes.skippedCount;
          this.v2SendDecryptWarnings = sendsRes.warnings;
          this.syncPartialDecryptState();
          this.invalidateMatchSummaryCache();
        } catch {
          await this.lock();
        }
      }
    } else if (sessionKeyB64 && encSync) {
      try {
        const rawBytes = fromBase64(sessionKeyB64);
        this.userKey = makeSymmetricKeyFromBytes(rawBytes);
        this.v2Session = null;
        const decrypted = await decryptSyncVault(encSync, this.userKey, this.getWebVaultBase(account));
        this.items = decrypted.items;
        this.trashedItems = decrypted.trashedItems;
        this.folders = decrypted.folders;
        this.organizations = decrypted.organizations;
        this.collections = decrypted.collections;
        this.sends = decrypted.sends;
        this.keyRing = decrypted.keyRing;
        this.resetPartialDecryptState();
        this.invalidateMatchSummaryCache();
      } catch {
        await this.lock();
      }
    }
    this.hydrated = true;
  }

  private async getOrCreateDeviceId(): Promise<string> {
    let id = await this.storage.localGet<string>(KEYS.DEVICE_ID);
    if (!id) {
      id = crypto.randomUUID();
      await this.storage.localSet(KEYS.DEVICE_ID, id);
    }
    return id;
  }

  async getSettings(): Promise<UserSettings> {
    const saved = await this.storage.localGet<Partial<UserSettings>>(KEYS.SETTINGS);
    return { ...DEFAULT_SETTINGS, ...(saved || {}) };
  }

  async updateSettings(partial: Partial<UserSettings>): Promise<VaultStateSnapshot> {
    const current = await this.getSettings();
    const next = { ...current, ...partial };
    await this.storage.localSet(KEYS.SETTINGS, next);
    if (this.isUnlocked()) {
      this.storage.onActivity?.(next.autoLockMinutes);
    }
    this.notifyVaultStateChanged();
    return this.getState();
  }

  private accountProfileKey(server: ServerConfig, email: string): string {
    return `${normalizeServerKey(server)}::${email.trim().toLowerCase()}`;
  }

  private async loadProfiles(): Promise<Record<string, StoredProfileRecord>> {
    const map = (await this.storage.localGet<Record<string, StoredProfileRecord>>(KEYS.ACCOUNT_PROFILES)) || {};
    // Seamless one-time migration of single-account storage into multi-account map
    const active = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (active && !active.isDemo) {
      const key = this.accountProfileKey(active.server, active.email);
      if (!map[key]) {
        const protectedKey = await this.storage.localGet<string>(KEYS.PROTECTED_KEY);
        const encSync = await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC);
        const tokens = await this.storage.localGet<StoredTokens>(KEYS.TOKENS);
        if (protectedKey && encSync) {
          map[key] = { id: key, account: active, tokens, protectedKey, encryptedSync: encSync };
          await this.storage.localSet(KEYS.ACCOUNT_PROFILES, map);
        }
      }
    }
    this.cachedAccountCount = Object.keys(map).length;
    return map;
  }

  private async saveProfileRecord(
    account: AccountInfo,
    protectedKey: string,
    encryptedSync: SyncResponse,
    tokens?: StoredTokens
  ): Promise<void> {
    if (account.isDemo) return;
    const map = await this.loadProfiles();
    const id = this.accountProfileKey(account.server, account.email);
    // Remove any legacy un-normalized duplicate entry for the same normalized server+email
    for (const existingKey of Object.keys(map)) {
      if (existingKey !== id) {
        const rec = map[existingKey];
        if (rec && this.accountProfileKey(rec.account.server, rec.account.email) === id) {
          delete map[existingKey];
        }
      }
    }
    map[id] = { id, account, tokens, protectedKey, encryptedSync };
    await this.storage.localSet(KEYS.ACCOUNT_PROFILES, map);
    this.cachedAccountCount = Object.keys(map).length;
  }

  async listStoredAccounts(): Promise<StoredAccountSummary[]> {
    const active = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const activeKey = active ? this.accountProfileKey(active.server, active.email) : '';
    const map = await this.loadProfiles();
    return Object.values(map)
      .map((rec) => {
        const recKey = this.accountProfileKey(rec.account.server, rec.account.email);
        return {
          id: rec.id,
          email: rec.account.email,
          name: rec.account.name || rec.account.email,
          server: rec.account.server,
          isV2: Boolean(rec.account.isV2),
          isActive: recKey === activeKey,
        };
      })
      .sort((a, b) => Number(b.isActive) - Number(a.isActive) || a.email.localeCompare(b.email));
  }

  async switchAccount(
    accountIdOrEmail: string,
    server?: ServerConfig
  ): Promise<{ switched: boolean; found: boolean; state: VaultStateSnapshot }> {
    await this.ensureHydrated();
    const map = await this.loadProfiles();
    const normInput = accountIdOrEmail.trim().toLowerCase();
    let target: StoredProfileRecord | undefined;

    if (server !== undefined) {
      // D07: When server is explicitly provided, ONLY allow exact (normalizedServer, normalizedEmail) match!
      const targetServerKey = normalizeServerKey(server);
      const exactKey = `${targetServerKey}::${normInput}`;
      target =
        map[exactKey] ??
        Object.values(map).find(
          (r) =>
            normalizeServerKey(r.account.server) === targetServerKey &&
            r.account.email.trim().toLowerCase() === normInput
        );
      if (!target && map[accountIdOrEmail]) {
        const byId = map[accountIdOrEmail];
        if (normalizeServerKey(byId.account.server) === targetServerKey) {
          target = byId;
        }
      }
    } else {
      // Direct profile ID match first
      target = map[accountIdOrEmail];
      if (!target) {
        // Email-only lookup ONLY when unambiguous (unique match across all stored servers)
        const emailMatches = Object.values(map).filter(
          (r) => r.account.email.trim().toLowerCase() === normInput
        );
        if (emailMatches.length === 1) {
          target = emailMatches[0];
        }
      }
    }

    if (!target) {
      return { switched: false, found: false, state: await this.getState(false) };
    }

    const active = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const targetKey = this.accountProfileKey(target.account.server, target.account.email);
    if (active && this.accountProfileKey(active.server, active.email) === targetKey) {
      return { switched: false, found: true, state: await this.getState(false) };
    }

    // Invalidate in-flight async operations & reprompt authorizations before swapping active account
    this.accountGeneration += 1;
    this.clearRepromptAuthorizations();
    // Lock current account first so keys are zeroized before swapping active encrypted cache
    await this.lock();
    await this.storage.localSet(KEYS.ACCOUNT, target.account);
    await this.storage.localSet(KEYS.PROTECTED_KEY, target.protectedKey);
    await this.storage.localSet(KEYS.ENCRYPTED_SYNC, target.encryptedSync);
    if (target.tokens) {
      await this.storage.localSet(KEYS.TOKENS, target.tokens);
    } else {
      await this.storage.localRemove([KEYS.TOKENS]);
    }
    this.encryptedSync = target.encryptedSync;
    this.hydrated = true;
    this.notifyVaultStateChanged();
    return { switched: true, found: true, state: await this.getState(false) };
  }

  /**
   * D09: Lightweight O(1) status probe for popup polling.
   * Never reads ENCRYPTED_SYNC or serializes items/folders/collections.
   */
  async getPopupSyncStatus(): Promise<PopupSyncStatus> {
    await this.ensureHydrated();
    const account = (await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT)) ?? null;
    if (this.cachedAccountCount === null) {
      await this.loadProfiles();
    }
    const activeAccountKey = account
      ? this.accountProfileKey(account.server, account.email)
      : '';
    const unconfirmedOps = await this.getUnconfirmedOps(activeAccountKey);
    const unlocked = Boolean(account && this.isUnlocked());
    const status: 'logged_out' | 'locked' | 'unlocked' = !account
      ? 'logged_out'
      : unlocked
        ? 'unlocked'
        : 'locked';
    return {
      stateVersion: this.stateVersion,
      activeAccountKey,
      status,
      isLocked: status === 'locked',
      isLoggedIn: Boolean(account),
      isV2: Boolean(account?.isV2 || this.v2Session),
      accountCount: this.cachedAccountCount ?? 0,
      unconfirmedCount: unconfirmedOps.length,
      desktopAccount: null,
    };
  }

  async getState(activity = true): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = (await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT)) ?? null;
    const activeAccountKey = account
      ? this.accountProfileKey(account.server, account.email)
      : '';
    const accounts = await this.listStoredAccounts();
    const settings = await this.getSettings();
    const unconfirmedOps = await this.getUnconfirmedOps(activeAccountKey);
    const pinEnabled = activeAccountKey ? await this.hasPinEnabledForKey(activeAccountKey) : false;
    const isV2 = Boolean(account?.isV2 || this.v2Session);
    const hasPremium = Boolean(
      this.encryptedSync?.profile?.premium ||
        this.encryptedSync?.profile?.premiumFromOrganization ||
        account?.isDemo
    );

    let iconBaseUrl = 'https://icons.bitwarden.net';
    if (account && !account.isDemo) {
      try {
        iconBaseUrl = resolveEndpoints(account.server).icons;
      } catch {
        // fallback
      }
    }

    if (!account) {
      return {
        status: 'logged_out',
        account: null,
        accounts,
        items: [],
        trashedItems: [],
        folders: [],
        organizations: [],
        collections: [],
        sends: [],
        settings,
        iconBaseUrl,
        hasPremium: false,
        pinEnabled: false,
        isV2: false,
        encryptionVersion: 1,
        serverVersion: null,
        partialDecryptCount: 0,
        decryptWarnings: [],
        stateVersion: this.stateVersion,
        activeAccountKey: '',
        unconfirmedOps: [],
      };
    }

    if (!this.isUnlocked()) {
      return {
        status: 'locked',
        account,
        accounts,
        items: [],
        trashedItems: [],
        folders: [],
        organizations: [],
        collections: [],
        sends: [],
        settings,
        iconBaseUrl,
        hasPremium,
        pinEnabled,
        isV2,
        encryptionVersion: isV2 ? 2 : 1,
        serverVersion: account.serverVersion ?? null,
        partialDecryptCount: 0,
        decryptWarnings: [],
        stateVersion: this.stateVersion,
        activeAccountKey,
        unconfirmedOps,
      };
    }

    if (activity) this.storage.onActivity?.(settings.autoLockMinutes);

    // D04: Always redact reprompt-protected items in bulk state snapshots.
    // AW-138-C01: Strip fido2Credentials[].keyValue from all UI-returned items.
    // Full secrets are served strictly on-demand via getItemDetail / authorizeItemReprompt.
    return {
      status: 'unlocked',
      account,
      accounts,
      items: this.items.map((item) => sanitizeItemForUi(redactRepromptItem(item))),
      trashedItems: this.trashedItems.map((item) => sanitizeItemForUi(redactRepromptItem(item))),
      folders: this.folders,
      organizations: this.organizations,
      collections: this.collections,
      sends: this.sends,
      settings,
      iconBaseUrl,
      hasPremium,
      pinEnabled,
      isV2,
      encryptionVersion: isV2 ? 2 : 1,
      serverVersion: account.serverVersion ?? null,
      partialDecryptCount: this.partialDecryptCount,
      decryptWarnings: [...this.decryptWarnings],
      stateVersion: this.stateVersion,
      activeAccountKey,
      unconfirmedOps,
    };
  }

  async getItemDetail(itemId: string): Promise<ItemDetailResult> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const accountKey = this.accountProfileKey(account.server, account.email);
    const item =
      this.items.find((i) => i.id === itemId) ??
      this.trashedItems.find((i) => i.id === itemId);
    if (!item) throw new Error('未找到该项目');

    if ((item.reprompt ?? 0) <= 0) {
      return { requiresReprompt: false, item: sanitizeItemForUi(structuredClone(item)) };
    }
    if (this.isItemRepromptAuthorized(accountKey, item.id, item.revisionDate ?? null)) {
      return { requiresReprompt: false, item: sanitizeItemForUi(structuredClone(item)) };
    }
    return { requiresReprompt: true, item: sanitizeItemForUi(redactRepromptItem(item)) };
  }

  async authorizeItemReprompt(itemId: string, masterPassword: string): Promise<VaultItem> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const protectedKey = await this.storage.localGet<string>(KEYS.PROTECTED_KEY);
    const encSync =
      this.encryptedSync ?? (await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC));
    if (!account || !protectedKey || !encSync) {
      throw new Error('未找到本地加密库，请重新登录');
    }

    const item =
      this.items.find((i) => i.id === itemId) ??
      this.trashedItems.find((i) => i.id === itemId);
    if (!item) throw new Error('未找到该项目');

    const masterKey = await makeMasterKey(masterPassword, account.email, account.kdf);
    let stretchedMasterKey: SymmetricCryptoKey | null = null;
    try {
      if (this.v2Session || account.isV2) {
        if (!this.v2Session || !isV2SyncResponse(encSync)) {
          throw new Error('会话状态异常，请重新解锁');
        }
        const verifiedV2 = await V2Session.open(encSync, masterKey);
        try {
          await verifiedV2.verifyAccount(encSync, account.userKeyId);
          if (
            verifiedV2.userKeyIdHex !== this.v2Session.userKeyIdHex ||
            !constantTimeBytesEqual(verifiedV2.userKey.keyBytes, this.v2Session.userKey.keyBytes)
          ) {
            throw new Error('主密码验证失败');
          }
        } finally {
          zeroize(verifiedV2.userKey.keyBytes);
        }
      } else {
        if (!this.userKey) throw new Error('密码库已锁定');
        stretchedMasterKey = await stretchMasterKey(masterKey);
        const verifiedUserKey = await decryptUserKey(protectedKey, stretchedMasterKey);
        try {
          if (!constantTimeBytesEqual(verifiedUserKey.raw, this.userKey.raw)) {
            throw new Error('主密码验证失败');
          }
        } finally {
          zeroize(verifiedUserKey.encKey);
          zeroize(verifiedUserKey.macKey);
          zeroize(verifiedUserKey.raw);
        }
      }
    } catch {
      throw new Error('主密码不正确，无法查看受保护项目');
    } finally {
      zeroize(masterKey);
      if (stretchedMasterKey) {
        zeroize(stretchedMasterKey.encKey);
        zeroize(stretchedMasterKey.macKey);
        zeroize(stretchedMasterKey.raw);
      }
    }

    const accountKey = this.accountProfileKey(account.server, account.email);
    this.repromptAuthorizations.set(this.repromptAuthKey(accountKey, item.id), {
      accountKey,
      itemId: item.id,
      revisionDate: item.revisionDate ?? null,
      authorizedAt: Date.now(),
    });
    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    this.notifyVaultStateChanged();
    return sanitizeItemForUi(structuredClone(item));
  }

  async startDemo(): Promise<VaultStateSnapshot> {
    const { sync, userKey, protectedUserKey } = await createEncryptedDemoVault();
    const account: AccountInfo = {
      userId: sync.profile.id,
      email: DEMO_EMAIL,
      name: 'Aster Demo',
      server: { preset: 'us' },
      isDemo: true,
      lastSync: Date.now(),
      kdf: DEMO_KDF,
    };

    await this.storage.localSet(KEYS.ACCOUNT, account);
    await this.storage.localSet(KEYS.PROTECTED_KEY, protectedUserKey);
    await this.storage.localSet(KEYS.ENCRYPTED_SYNC, sync);
    await this.storage.localRemove([KEYS.TOKENS]);
    await this.storage.sessionSet(KEYS.SESSION_USER_KEY, toBase64(userKey.raw));

    this.encryptedSync = sync;
    this.userKey = userKey;
    const decrypted = await decryptSyncVault(sync, userKey, this.getWebVaultBase(account));
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.sends = decrypted.sends;
    this.keyRing = decrypted.keyRing;
    this.resetPartialDecryptState();
    this.hydrated = true;

    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  private twoFactorScopeKey(server: ServerConfig, email: string): string {
    return `${normalizeServerKey(server)}::${email.trim().toLowerCase()}`;
  }

  private async getRemembered2faToken(server: ServerConfig, email: string): Promise<string | null> {
    const map = (await this.storage.localGet<Record<string, string>>(KEYS.TWO_FACTOR_TOKENS)) || {};
    return map[this.twoFactorScopeKey(server, email)] || null;
  }

  private async saveRemembered2faToken(server: ServerConfig, email: string, token: string): Promise<void> {
    const trimmed = token.trim();
    if (!trimmed) return;
    const map = (await this.storage.localGet<Record<string, string>>(KEYS.TWO_FACTOR_TOKENS)) || {};
    map[this.twoFactorScopeKey(server, email)] = trimmed;
    await this.storage.localSet(KEYS.TWO_FACTOR_TOKENS, map);
  }

  async clearRemembered2fa(server?: ServerConfig, email?: string): Promise<boolean> {
    const map = (await this.storage.localGet<Record<string, string>>(KEYS.TWO_FACTOR_TOKENS)) || {};
    if (server && email) {
      delete map[this.twoFactorScopeKey(server, email)];
      await this.storage.localSet(KEYS.TWO_FACTOR_TOKENS, map);
      return true;
    }
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (account) {
      delete map[this.twoFactorScopeKey(account.server, account.email)];
      await this.storage.localSet(KEYS.TWO_FACTOR_TOKENS, map);
      return true;
    }
    return false;
  }

  async login(params: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
    twoFactor?: {
      provider: TwoFactorProviderType;
      token: string;
      remember?: boolean;
    };
    newDeviceOtp?: string;
  }): Promise<
    | { ok: true; state: VaultStateSnapshot }
    | { ok: false; challenge: TwoFactorRequiredError | NewDeviceVerificationError }
  > {
    const email = params.email.trim().toLowerCase();
    const kdfResp = await prelogin(params.server, email);
    const kdf = {
      kdf: kdfResp.kdf,
      kdfIterations: kdfResp.kdfIterations,
      kdfMemory: kdfResp.kdfMemory ?? undefined,
      kdfParallelism: kdfResp.kdfParallelism ?? undefined,
    };

    const masterKey = await makeMasterKey(params.masterPassword, email, kdf);
    const masterPasswordHash = await hashMasterPassword(params.masterPassword, masterKey, 1);
    const deviceIdentifier = await this.getOrCreateDeviceId();

    const remembered = !params.twoFactor
      ? await this.getRemembered2faToken(params.server, email)
      : null;
    const usedRemembered = Boolean(remembered);
    const effectiveTwoFactor =
      params.twoFactor ??
      (remembered
        ? { provider: TwoFactorProviderType.Remember, token: remembered, remember: false }
        : undefined);

    const result = await loginWithPassword({
      server: params.server,
      email,
      masterPasswordHash,
      deviceIdentifier,
      twoFactor: effectiveTwoFactor,
      newDeviceOtp: params.newDeviceOtp,
    });

    if (!result.ok) {
      zeroize(masterKey);
      if (usedRemembered && result.challenge.kind === 'two_factor') {
        // Server rejected/expired remembered 2FA token — wipe it immediately!
        await this.clearRemembered2fa(params.server, email);
      }
      return { ok: false, challenge: result.challenge };
    }

    const tokenData = result.data;
    const returnedTfToken =
      tokenData.TwoFactorToken ||
      (tokenData as unknown as { twoFactorToken?: string }).twoFactorToken;
    if (returnedTfToken) {
      await this.saveRemembered2faToken(params.server, email, returnedTfToken);
    }

    let stretchedMasterKey: SymmetricCryptoKey | null = null;
    try {
      // Fetch encrypted vault from Bitwarden / Vaultwarden server
      const sync = await syncVault(params.server, tokenData.access_token);
      const serverVersion = await fetchServerVersion(params.server);
      const tokens: StoredTokens = {
        accessToken: tokenData.access_token,
        refreshToken: tokenData.refresh_token,
        expiresAt: Date.now() + (tokenData.expires_in || 3600) * 1000,
      };

      if (isV2SyncResponse(sync)) {
        const boundKeyId = bindV2Login(sync, tokenData, email, kdf);
        const v2Session = await V2Session.open(sync, masterKey);
        await v2Session.verifyAccount(sync, boundKeyId);
        const userKeyId = boundKeyId || v2Session.userKeyIdHex;
        const decrypted = await v2Session.decryptVault(sync);

        const account: AccountInfo = {
          userId: sync.profile.id,
          email: sync.profile.email || email,
          name: sync.profile.name || email.split('@')[0],
          server: params.server,
          isDemo: false,
          lastSync: Date.now(),
          kdf,
          isV2: true,
          userKeyId,
          serverVersion,
        };
        const sendsRes = await this.decryptV2Sends(v2Session, sync.sends, account);

        // Commit unlocked state in memory BEFORE writing storage so concurrent GET_STATE
        // triggered by chrome.storage.onChanged never observes a half-written "locked" state.
        this.accountGeneration += 1;
        this.clearRepromptAuthorizations();
        this.encryptedSync = sync;
        this.userKey = null;
        this.keyRing = decrypted.orgKeys.size > 0
          ? { userKey: null, orgKeys: decrypted.orgKeys }
          : null;
        this.v2Session = v2Session;
        this.items = decrypted.items;
        this.trashedItems = decrypted.trashedItems;
        this.folders = decrypted.folders;
        this.organizations = decrypted.organizations;
        this.collections = decrypted.collections;
        this.sends = sendsRes.sends;
        this.v2VaultSkippedCount = decrypted.skippedItemsCount;
        this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
        this.v2SendSkippedCount = sendsRes.skippedCount;
        this.v2SendDecryptWarnings = sendsRes.warnings;
        this.syncPartialDecryptState();
        this.hydrated = true;

        await this.storage.localSet(KEYS.ACCOUNT, account);
        await this.storage.localSet(KEYS.TOKENS, tokens);
        await this.storage.localSet(KEYS.PROTECTED_KEY, sync.profile.key);
        await this.storage.localSet(KEYS.ENCRYPTED_SYNC, sync);
        await this.saveProfileRecord(account, sync.profile.key, sync, tokens);
        await this.storage.sessionSet(KEYS.SESSION_V2_KEY, toBase64(v2Session.serializeKey()));
        await this.storage.sessionRemove([KEYS.SESSION_USER_KEY]);

        const settings = await this.getSettings();
        this.storage.onActivity?.(settings.autoLockMinutes);
        this.notifyVaultStateChanged();
        return { ok: true, state: await this.getState() };
      }

      if (sync.profile.privateKey?.startsWith('7.')) {
        throw new Error('invalid_client_version');
      }

      stretchedMasterKey = await stretchMasterKey(masterKey);
      const protectedUserKey = tokenData.Key || sync.profile.key;
      if (!protectedUserKey) {
        throw new Error('服务器未返回加密主密钥 (profile.key)');
      }

      const userKey = await decryptUserKey(protectedUserKey, stretchedMasterKey);
      const account: AccountInfo = {
        userId: sync.profile.id,
        email: sync.profile.email || email,
        name: sync.profile.name || email.split('@')[0],
        server: params.server,
        isDemo: false,
        lastSync: Date.now(),
        kdf,
        isV2: false,
        serverVersion,
      };
      const decrypted = await decryptSyncVault(sync, userKey, this.getWebVaultBase(account));

      // Commit unlocked state in memory BEFORE writing storage so concurrent GET_STATE
      // triggered by chrome.storage.onChanged never observes a half-written "locked" state.
      this.accountGeneration += 1;
      this.clearRepromptAuthorizations();
      this.encryptedSync = sync;
      this.v2Session = null;
      this.userKey = userKey;
      this.items = decrypted.items;
      this.trashedItems = decrypted.trashedItems;
      this.folders = decrypted.folders;
      this.organizations = decrypted.organizations;
      this.collections = decrypted.collections;
      this.sends = decrypted.sends;
      this.keyRing = decrypted.keyRing;
      this.resetPartialDecryptState();
      this.hydrated = true;

      await this.storage.localSet(KEYS.ACCOUNT, account);
      await this.storage.localSet(KEYS.TOKENS, tokens);
      await this.storage.localSet(KEYS.PROTECTED_KEY, protectedUserKey);
      await this.storage.localSet(KEYS.ENCRYPTED_SYNC, sync);
      await this.saveProfileRecord(account, protectedUserKey, sync, tokens);
      await this.storage.sessionSet(KEYS.SESSION_USER_KEY, toBase64(userKey.raw));
      await this.storage.sessionRemove([KEYS.SESSION_V2_KEY]);

      const settings = await this.getSettings();
      this.storage.onActivity?.(settings.autoLockMinutes);
      this.notifyVaultStateChanged();
      return { ok: true, state: await this.getState() };
    } finally {
      zeroize(masterKey);
      if (stretchedMasterKey) {
        zeroize(stretchedMasterKey.encKey);
        zeroize(stretchedMasterKey.macKey);
        zeroize(stretchedMasterKey.raw);
      }
    }
  }

  async sendEmail2fa(params: {
    server: ServerConfig;
    email: string;
    masterPassword: string;
  }): Promise<void> {
    const email = params.email.trim().toLowerCase();
    const kdfResp = await prelogin(params.server, email);
    const kdf = {
      kdf: kdfResp.kdf,
      kdfIterations: kdfResp.kdfIterations,
      kdfMemory: kdfResp.kdfMemory ?? undefined,
      kdfParallelism: kdfResp.kdfParallelism ?? undefined,
    };
    const masterKey = await makeMasterKey(params.masterPassword, email, kdf);
    try {
      const masterPasswordHash = await hashMasterPassword(params.masterPassword, masterKey, 1);
      await sendEmail2faLogin(params.server, email, masterPasswordHash);
    } finally {
      zeroize(masterKey);
    }
  }

  async unlock(masterPassword: string): Promise<VaultStateSnapshot> {
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const protectedKey = await this.storage.localGet<string>(KEYS.PROTECTED_KEY);
    const encSync = await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC);

    if (!account || !protectedKey || !encSync) {
      throw new Error('未找到本地加密库，请重新登录');
    }

    const masterKey = await makeMasterKey(masterPassword, account.email, account.kdf);
    let stretchedMasterKey: SymmetricCryptoKey | null = null;

    try {
      if (account.isV2 || isV2SyncResponse(encSync)) {
        if (account.isV2 && !isV2SyncResponse(encSync)) {
          throw new Error('本地加密缓存版本异常，请重新登录');
        }
        const v2Session = await V2Session.open(encSync, masterKey);
        await v2Session.verifyAccount(encSync, account.userKeyId);
        const decrypted = await v2Session.decryptVault(encSync);
        const sendsRes = await this.decryptV2Sends(v2Session, encSync.sends, account);

        this.encryptedSync = encSync;
        this.userKey = null;
        this.keyRing = decrypted.orgKeys.size > 0
          ? { userKey: null, orgKeys: decrypted.orgKeys }
          : null;
        this.v2Session = v2Session;
        this.items = decrypted.items;
        this.trashedItems = decrypted.trashedItems;
        this.folders = decrypted.folders;
        this.organizations = decrypted.organizations;
        this.collections = decrypted.collections;
        this.sends = sendsRes.sends;
        this.v2VaultSkippedCount = decrypted.skippedItemsCount;
        this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
        this.v2SendSkippedCount = sendsRes.skippedCount;
        this.v2SendDecryptWarnings = sendsRes.warnings;
        this.syncPartialDecryptState();
        this.hydrated = true;

        await this.storage.sessionSet(KEYS.SESSION_V2_KEY, toBase64(v2Session.serializeKey()));
        await this.storage.sessionRemove([KEYS.SESSION_USER_KEY]);

        const settings = await this.getSettings();
        this.storage.onActivity?.(settings.autoLockMinutes);
        this.notifyVaultStateChanged();
        return this.getState();
      }

      stretchedMasterKey = await stretchMasterKey(masterKey);
      const userKey = await decryptUserKey(protectedKey, stretchedMasterKey);
      const decrypted = await decryptSyncVault(encSync, userKey, this.getWebVaultBase(account));

      this.encryptedSync = encSync;
      this.v2Session = null;
      this.userKey = userKey;
      this.items = decrypted.items;
      this.trashedItems = decrypted.trashedItems;
      this.folders = decrypted.folders;
      this.organizations = decrypted.organizations;
      this.collections = decrypted.collections;
      this.sends = decrypted.sends;
      this.keyRing = decrypted.keyRing;
      this.resetPartialDecryptState();
      this.hydrated = true;

      await this.storage.sessionSet(KEYS.SESSION_USER_KEY, toBase64(userKey.raw));
      await this.storage.sessionRemove([KEYS.SESSION_V2_KEY]);

      const settings = await this.getSettings();
      this.storage.onActivity?.(settings.autoLockMinutes);
      this.notifyVaultStateChanged();
      return this.getState();
    } catch {
      throw new Error('主密码不正确，无法解密本地密钥');
    } finally {
      zeroize(masterKey);
      if (stretchedMasterKey) {
        zeroize(stretchedMasterKey.encKey);
        zeroize(stretchedMasterKey.macKey);
        zeroize(stretchedMasterKey.raw);
      }
    }
  }

  private async loadPinConfigs(): Promise<Record<string, StoredPinConfig>> {
    const raw = await this.storage.localGet<Record<string, StoredPinConfig>>(KEYS.PIN_CONFIGS);
    return raw && typeof raw === 'object' ? { ...raw } : {};
  }

  private async hasPinEnabledForKey(accountKey: string): Promise<boolean> {
    if (!accountKey) return false;
    const configs = await this.loadPinConfigs();
    const cfg = configs[accountKey];
    return Boolean(cfg && cfg.wrappedKey && cfg.salt);
  }

  async enablePin(pin: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) {
      throw new Error('请先解锁密码库后再设置本地 PIN 码');
    }
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) {
      throw new Error('未登录账号');
    }
    const normalizedPin = pin.trim();
    if (normalizedPin.length < 4) {
      throw new Error('PIN 码至少需要 4 位');
    }

    const isV2 = Boolean(this.v2Session);
    const rawKey = this.v2Session
      ? this.v2Session.serializeKey()
      : this.userKey
        ? this.userKey.raw.slice()
        : null;
    if (!rawKey) {
      throw new Error('当前会话密钥不可用');
    }

    try {
      const { wrappedKey, salt } = await wrapBytesWithPin(rawKey, normalizedPin);
      const accountKey = this.accountProfileKey(account.server, account.email);
      const configs = await this.loadPinConfigs();
      configs[accountKey] = {
        wrappedKey,
        salt,
        failedAttempts: 0,
        isV2,
      };
      await this.storage.localSet(KEYS.PIN_CONFIGS, configs);
      this.notifyVaultStateChanged();
      return this.getState();
    } finally {
      zeroize(rawKey);
    }
  }

  async disablePin(): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) {
      throw new Error('密码库已锁定，请先解锁后再移除 PIN 码');
    }
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) {
      throw new Error('未登录账号');
    }
    const accountKey = this.accountProfileKey(account.server, account.email);
    const configs = await this.loadPinConfigs();
    if (accountKey in configs) {
      delete configs[accountKey];
      await this.storage.localSet(KEYS.PIN_CONFIGS, configs);
    }
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async unlockWithPin(pin: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const encSync = await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC);
    if (!account || !encSync) {
      throw new Error('未找到本地加密库，请重新登录');
    }
    const accountKey = this.accountProfileKey(account.server, account.email);
    const configs = await this.loadPinConfigs();
    const cfg = configs[accountKey];
    if (!cfg || !cfg.wrappedKey || !cfg.salt) {
      throw new Error('尚未设置本地 PIN 码');
    }

    // Increment and persist attempt count BEFORE Argon2id derivation (mirrors Desktop AW-138-H08)
    const attempts = (Number.isFinite(cfg.failedAttempts) ? cfg.failedAttempts : 0) + 1;
    if (attempts > MAX_PIN_ATTEMPTS) {
      delete configs[accountKey];
      await this.storage.localSet(KEYS.PIN_CONFIGS, configs);
      this.notifyVaultStateChanged();
      throw new Error('PIN_WIPED: 连续 5 次 PIN 验证失败，本地 PIN 已自动清除，请使用主密码解锁');
    }
    configs[accountKey] = { ...cfg, failedAttempts: attempts };
    await this.storage.localSet(KEYS.PIN_CONFIGS, configs);

    let rawKey: Uint8Array | null = null;
    try {
      rawKey = await unwrapBytesWithPin(cfg.wrappedKey, cfg.salt, pin);
      const keyInput = cfg.isV2 || account.isV2 || isV2SyncResponse(encSync)
        ? { v2KeyB64: toBase64(rawKey) }
        : { userKeyB64: toBase64(rawKey) };
      const state = await this.unlockWithDesktopKey(account.email, keyInput);

      // Reset failedAttempts upon verified unlock
      const latestConfigs = await this.loadPinConfigs();
      if (latestConfigs[accountKey]) {
        latestConfigs[accountKey] = { ...latestConfigs[accountKey], failedAttempts: 0 };
        await this.storage.localSet(KEYS.PIN_CONFIGS, latestConfigs);
      }
      return state;
    } catch {
      if (attempts >= MAX_PIN_ATTEMPTS) {
        const latestConfigs = await this.loadPinConfigs();
        delete latestConfigs[accountKey];
        await this.storage.localSet(KEYS.PIN_CONFIGS, latestConfigs);
        this.notifyVaultStateChanged();
        throw new Error('PIN_WIPED: 连续 5 次 PIN 验证失败，本地 PIN 已自动清除，请使用主密码解锁');
      }
      throw new Error(`PIN 码错误（剩余 ${MAX_PIN_ATTEMPTS - attempts} 次尝试机会）`);
    } finally {
      zeroize(rawKey);
    }
  }

  /**
   * Export the currently unlocked RAM session key (V1 UserKey or V2 COSE key)
   * for authenticated Desktop Native Messaging bidirectional sync (never persisted to disk).
   */
  exportActiveSessionKeys(): { userKeyB64?: string; v2KeyB64?: string } {
    if (this.v2Session) {
      return { v2KeyB64: toBase64(this.v2Session.serializeKey()) };
    }
    if (this.userKey) {
      return { userKeyB64: toBase64(this.userKey.raw) };
    }
    return {};
  }

  /**
   * Unlock the extension using the session key (V1 UserKey or V2 COSE key) handed over
   * via authenticated Desktop Native Messaging.
   */
  async unlockWithDesktopKey(
    desktopEmail: string,
    keyInput: string | { userKeyB64?: string; v2KeyB64?: string }
  ): Promise<VaultStateSnapshot> {
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const encSync = await this.storage.localGet<SyncResponse>(KEYS.ENCRYPTED_SYNC);

    if (!account || !encSync) {
      throw new Error('插件尚未登录过账号，请先在插件登录一次');
    }
    if (
      !desktopEmail ||
      account.email.trim().toLowerCase() !== desktopEmail.trim().toLowerCase()
    ) {
      throw new Error(
        `桌面端账号 (${desktopEmail}) 与插件当前账号 (${account.email}) 不一致`
      );
    }

    const userKeyB64 = typeof keyInput === 'string' ? keyInput : keyInput.userKeyB64 || '';
    const v2KeyB64 = typeof keyInput === 'string' ? '' : keyInput.v2KeyB64 || '';

    if (account.isV2 || isV2SyncResponse(encSync)) {
      if (!v2KeyB64) {
        throw new Error('桌面端未返回 V2 会话密钥，请先更新桌面端或直接输入主密码解锁');
      }
      const coseBytes = fromBase64(v2KeyB64);
      const v2Session = V2Session.fromSerializedKey(coseBytes);
      try {
        await v2Session.verifyAccount(encSync, account.userKeyId);
      } catch {
        zeroize(v2Session.userKey.keyBytes);
        throw new Error('桌面端与扩展的 V2 账号密钥不匹配，请使用主密码登录');
      }
      const decrypted = await v2Session.decryptVault(encSync);
      const sendsRes = await this.decryptV2Sends(v2Session, encSync.sends, account);

      this.encryptedSync = encSync;
      this.userKey = null;
      this.keyRing = decrypted.orgKeys.size > 0
        ? { userKey: null, orgKeys: decrypted.orgKeys }
        : null;
      this.v2Session = v2Session;
      this.items = decrypted.items;
      this.trashedItems = decrypted.trashedItems;
      this.folders = decrypted.folders;
      this.organizations = decrypted.organizations;
      this.collections = decrypted.collections;
      this.sends = sendsRes.sends;
      this.v2VaultSkippedCount = decrypted.skippedItemsCount;
      this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
      this.v2SendSkippedCount = sendsRes.skippedCount;
      this.v2SendDecryptWarnings = sendsRes.warnings;
      this.syncPartialDecryptState();
      this.hydrated = true;

      await this.storage.sessionSet(KEYS.SESSION_V2_KEY, toBase64(v2Session.serializeKey()));
      await this.storage.sessionRemove([KEYS.SESSION_USER_KEY]);

      const settings = await this.getSettings();
      this.storage.onActivity?.(settings.autoLockMinutes);
      this.notifyVaultStateChanged();
      return this.getState();
    }

    if (!userKeyB64) {
      throw new Error('桌面端未返回会话密钥，请先更新并重启桌面端');
    }

    const raw = fromBase64(userKeyB64);
    if (raw.length !== 64) {
      throw new Error('桌面端返回的会话密钥格式无效');
    }
    const userKey: SymmetricCryptoKey = {
      encKey: raw.slice(0, 32),
      macKey: raw.slice(32, 64),
      raw,
    };

    // An email address alone cannot distinguish accounts on different servers.
    const wrapped = encSync.profile.privateKey;
    try {
      if (!wrapped?.startsWith('2.')) throw new Error();
      const check = await decryptToBytes(wrapped, userKey);
      zeroize(check);
    } catch {
      zeroize(userKey.encKey); zeroize(userKey.macKey); zeroize(userKey.raw);
      throw new Error('桌面端与扩展的账号密钥不匹配，请使用主密码登录');
    }
    const decrypted = await decryptSyncVault(encSync, userKey, this.getWebVaultBase(account));

    this.encryptedSync = encSync;
    this.v2Session = null;
    this.userKey = userKey;
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.organizations = decrypted.organizations;
    this.collections = decrypted.collections;
    this.sends = decrypted.sends;
    this.keyRing = decrypted.keyRing;
    this.resetPartialDecryptState();
    this.hydrated = true;

    await this.storage.sessionSet(KEYS.SESSION_USER_KEY, toBase64(userKey.raw));
    await this.storage.sessionRemove([KEYS.SESSION_V2_KEY]);

    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async lock(): Promise<VaultStateSnapshot> {
    this.accountGeneration += 1;
    this.clearRepromptAuthorizations();
    if (this.userKey) {
      zeroize(this.userKey.encKey);
      zeroize(this.userKey.macKey);
      zeroize(this.userKey.raw);
    }
    if (this.v2Session) {
      zeroize(this.v2Session.userKey.keyBytes);
    }
    if (this.keyRing) {
      for (const k of this.keyRing.orgKeys.values()) {
        zeroize(k.encKey);
        zeroize(k.macKey);
        zeroize(k.raw);
      }
    }
    this.userKey = null;
    this.v2Session = null;
    this.keyRing = null;
    this.items = [];
    this.trashedItems = [];
    this.folders = [];
    this.organizations = [];
    this.collections = [];
    this.sends = [];
    this.lastRevisionDate = null;
    this.resetPartialDecryptState();
    await this.storage.sessionRemove([KEYS.SESSION_USER_KEY, KEYS.SESSION_V2_KEY]);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async logout(): Promise<VaultStateSnapshot> {
    this.accountGeneration += 1;
    this.clearRepromptAuthorizations();
    const active = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const profiles = await this.loadProfiles();
    if (active) {
      const activeKey = this.accountProfileKey(active.server, active.email);
      delete profiles[activeKey];
      await this.storage.localSet(KEYS.ACCOUNT_PROFILES, profiles);
      this.cachedAccountCount = Object.keys(profiles).length;
      const ops = await this.loadUnconfirmedOps();
      const filteredOps = ops.filter((o) => o.accountKey !== activeKey);
      if (filteredOps.length !== ops.length) {
        await this.saveUnconfirmedOps(filteredOps);
      }
      const pinConfigs = await this.loadPinConfigs();
      if (activeKey in pinConfigs) {
        delete pinConfigs[activeKey];
        await this.storage.localSet(KEYS.PIN_CONFIGS, pinConfigs);
      }
    }
    const remaining = Object.values(profiles);
    if (remaining.length > 0) {
      const next = remaining[0];
      await this.storage.localSet(KEYS.ACCOUNT, next.account);
      await this.storage.localSet(KEYS.PROTECTED_KEY, next.protectedKey);
      await this.storage.localSet(KEYS.ENCRYPTED_SYNC, next.encryptedSync);
      if (next.tokens) await this.storage.localSet(KEYS.TOKENS, next.tokens);
      else await this.storage.localRemove([KEYS.TOKENS]);
      this.encryptedSync = next.encryptedSync;
    } else {
      this.encryptedSync = null;
      await this.storage.localRemove([
        KEYS.ACCOUNT,
        KEYS.TOKENS,
        KEYS.PROTECTED_KEY,
        KEYS.ENCRYPTED_SYNC,
      ]);
    }
    await this.lock();
    return this.getState();
  }

  private async expireSession() {
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    await this.logout();
    if (account) await this.clearRemembered2fa(account.server, account.email);
  }

  private async withValidToken<T>(fn: (accessToken: string, server: ServerConfig) => Promise<T>): Promise<T> {
    const key = this.currentSessionToken();
    try {
      return await this.requestWithRefresh(fn);
    } catch (err) {
      if (key && this.currentSessionToken() === key && (err as {status?: number}).status === 401) {
        await this.expireSession();
        throw new Error('会话已过期，请重新登录');
      }
      throw err;
    }
  }

  private async requestWithRefresh<T>(fn: (accessToken: string, server: ServerConfig) => Promise<T>): Promise<T> {
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    let tokens = await this.storage.localGet<StoredTokens>(KEYS.TOKENS);
    if (!account || !tokens) {
      throw new Error('登录状态已失效，请重新登录');
    }
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    const doRefresh = async (): Promise<string> => {
      if (!tokens?.refreshToken) {
        throw Object.assign(new Error('会话已过期，请重新登录'), {status:401});
      }
      const refreshed = await refreshAccessToken(account.server, tokens.refreshToken);
      tokens = {
        accessToken: refreshed.access_token,
        refreshToken: refreshed.refresh_token || tokens.refreshToken,
        expiresAt: Date.now() + (refreshed.expires_in || 3600) * 1000,
      };
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        tokens,
      });
      return tokens.accessToken;
    };

    let accessToken = tokens.accessToken;
    if (Date.now() > tokens.expiresAt - 60_000) {
      accessToken = await doRefresh();
    }

    try {
      return await fn(accessToken, account.server);
    } catch (err) {
      if ((err as Error & { status?: number })?.status === 401) {
        accessToken = await doRefresh();
        return fn(accessToken, account.server);
      }
      throw err;
    }
  }

  async syncIfRevisionChanged(background = true): Promise<{ changed: boolean; state: VaultStateSnapshot }> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) {
      return { changed: false, state: await this.getState(false) };
    }
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account || account.isDemo) {
      return { changed: false, state: await this.getState(!background) };
    }

    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    const prevRev = this.lastRevisionDate ?? account.lastRevisionDate ?? null;
    const remoteRev = await this.withValidToken((token, server) =>
      getAccountRevisionDate(server, token)
    );

    if (prevRev !== null && remoteRev !== null && prevRev === remoteRev) {
      return { changed: false, state: await this.getState(!background) };
    }

    // First check after fresh sync: baseline revision if remote timestamp predates lastSync
    if (prevRev === null && remoteRev !== null && account.lastSync && remoteRev + 2000 < account.lastSync) {
      if (this.accountGeneration === expectedGeneration) {
        this.lastRevisionDate = remoteRev;
        account.lastRevisionDate = remoteRev;
        await this.commitActiveAccountSnapshot({
          expectedAccountKey,
          expectedGeneration,
          account,
        });
      }
      return { changed: false, state: await this.getState(!background) };
    }

    const state = await this.sync(background);
    if (remoteRev !== null && this.accountGeneration === expectedGeneration) {
      this.lastRevisionDate = remoteRev;
      const latestAcc = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
      if (
        latestAcc &&
        this.accountProfileKey(latestAcc.server, latestAcc.email) === expectedAccountKey
      ) {
        latestAcc.lastRevisionDate = remoteRev;
        await this.commitActiveAccountSnapshot({
          expectedAccountKey,
          expectedGeneration,
          account: latestAcc,
        });
      }
    }
    return { changed: true, state };
  }

  async sync(background = false): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');

    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');

    if (account.isDemo) {
      account.lastSync = Date.now();
      await this.storage.localSet(KEYS.ACCOUNT, account);
      return this.getState(!background);
    }

    const session = this.currentSessionToken();
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    const syncStartedAt = Date.now();
    const previous = this.encryptedSync;
    const sync = await this.withValidToken((token, server) => syncVault(server, token));
    if (session !== this.currentSessionToken() || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }
    if (this.encryptedSync?.profile.key && sync.profile.key && sync.profile.key !== this.encryptedSync.profile.key) {
      await this.expireSession();
      throw new Error('会话已过期，请重新登录');
    }

    if (this.v2Session) {
      if (!isV2SyncResponse(sync)) {
        await this.expireSession();
        throw new Error('会话已过期，请重新登录');
      }
      await this.v2Session.verifyAccount(sync, account.userKeyId);
      const decrypted = await this.v2Session.decryptVault(sync);
      const sendsRes = await this.decryptV2Sends(this.v2Session, sync.sends, account);
      const srvVer = !background || !account.serverVersion
        ? await fetchServerVersion(account.server)
        : account.serverVersion;
      if (session !== this.currentSessionToken() || this.accountGeneration !== expectedGeneration) {
        throw new Error('会话已变化');
      }
      if (previous !== this.encryptedSync) return this.getState(!background);
      account.lastSync = Date.now();
      if (srvVer) account.serverVersion = srvVer;
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        account,
        encryptedSync: sync,
      });
      if (session !== this.currentSessionToken() || this.accountGeneration !== expectedGeneration) {
        throw new Error('会话已变化');
      }
      this.encryptedSync = sync;
      this.keyRing = decrypted.orgKeys.size > 0
        ? { userKey: null, orgKeys: decrypted.orgKeys }
        : null;
      this.items = decrypted.items;
      this.trashedItems = decrypted.trashedItems;
      this.folders = decrypted.folders;
      this.organizations = decrypted.organizations;
      this.collections = decrypted.collections;
      this.sends = sendsRes.sends;
      this.v2VaultSkippedCount = decrypted.skippedItemsCount;
      this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
      this.v2SendSkippedCount = sendsRes.skippedCount;
      this.v2SendDecryptWarnings = sendsRes.warnings;
      this.syncPartialDecryptState();
      this.pruneStaleRepromptAuthorizations(expectedAccountKey);
      await this.reconcileUnconfirmedOpsAfterSync(expectedAccountKey, syncStartedAt);
      this.notifyVaultStateChanged();
      return this.getState(!background);
    }

    if (sync.profile.privateKey?.startsWith('7.')) {
      await this.expireSession();
      throw new Error('会话已过期，请重新登录');
    }
    const decrypted = await decryptSyncVault(sync, this.userKey!, this.getWebVaultBase(account));
    const srvVer = !background || !account.serverVersion
      ? await fetchServerVersion(account.server)
      : account.serverVersion;

    if (session !== this.currentSessionToken() || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }
    if (previous !== this.encryptedSync) return this.getState(!background);
    account.lastSync = Date.now();
    if (srvVer) account.serverVersion = srvVer;
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      account,
      encryptedSync: sync,
    });

    if (session !== this.currentSessionToken() || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }
    this.encryptedSync = sync;
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.organizations = decrypted.organizations;
    this.collections = decrypted.collections;
    this.sends = decrypted.sends;
    this.keyRing = decrypted.keyRing;
    this.resetPartialDecryptState();
    this.pruneStaleRepromptAuthorizations(expectedAccountKey);
    await this.reconcileUnconfirmedOpsAfterSync(expectedAccountKey, syncStartedAt);
    this.notifyVaultStateChanged();
    return this.getState(!background);
  }

  private async applyV2Write(params: {
    method: 'POST' | 'PUT' | 'DELETE';
    path: string;
    body?: Record<string, unknown>;
    targetId?: string;
    checkFolderId?: string | null;
    isFolderOp?: boolean;
    onRequestSent?: () => void;
    confirm: (id: string, before: SyncResponse, after: SyncResponse) => boolean;
  }): Promise<VaultStateSnapshot> {
    const v2 = this.v2Session;
    const before = this.encryptedSync;
    if (!v2 || !before) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    // 1. Preflight fresh sync & conflict check
    const fresh = await this.withValidToken((token, server) => syncVault(server, token));
    if (this.v2Session !== v2 || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }
    if (!isV2SyncResponse(fresh)) {
      await this.expireSession();
      throw new Error('会话已过期，请重新登录');
    }
    await v2.verifyAccount(fresh, account.userKeyId);

    if (params.targetId) {
      if (params.isFolderOp) {
        const oldF = (before.folders || []).find((f) => f.id === params.targetId);
        const freshF = (fresh.folders || []).find((f) => f.id === params.targetId);
        if (!sameRawFolder(oldF, freshF)) throw new Error('V2_CONFLICT');
      } else {
        const oldC = (before.ciphers || []).find((c) => c.id === params.targetId);
        const freshC = (fresh.ciphers || []).find((c) => c.id === params.targetId);
        if (!sameV2RawCipher(oldC, freshC)) throw new Error('V2_CONFLICT');
      }
    }
    if (params.checkFolderId) {
      const oldF = (before.folders || []).find((f) => f.id === params.checkFolderId);
      const freshF = (fresh.folders || []).find((f) => f.id === params.checkFolderId);
      if (!freshF || !sameRawFolder(oldF, freshF)) throw new Error('V2_CONFLICT');
    }

    // 2. Execute write without auto-redirect
    params.onRequestSent?.();
    const resp = await this.withValidToken((token, server) =>
      v2RequestApi<Record<string, unknown>>(server, token, params.method, params.path, params.body)
    );
    if (this.v2Session !== v2 || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }

    const resolvedId = params.targetId || (typeof resp?.id === 'string' ? resp.id : '');
    if (!resolvedId || !UUID_RE.test(resolvedId)) {
      throw Object.assign(new Error('V2_WRITE_UNCONFIRMED'), { unconfirmed: true });
    }
    if (!params.targetId) {
      const collided =
        (before.ciphers || []).some((c) => c.id === resolvedId) ||
        (before.folders || []).some((f) => f.id === resolvedId);
      if (collided) {
        throw Object.assign(new Error('V2_WRITE_UNCONFIRMED'), { unconfirmed: true });
      }
    }

    // 3. Post-write readback sync & strict verification
    const after = await this.withValidToken((token, server) => syncVault(server, token));
    if (this.v2Session !== v2 || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }
    if (!isV2SyncResponse(after)) {
      await this.expireSession();
      throw new Error('会话已过期，请重新登录');
    }
    await v2.verifyAccount(after, account.userKeyId);
    if (!params.confirm(resolvedId, before, after)) {
      throw Object.assign(new Error('V2_WRITE_UNCONFIRMED'), { unconfirmed: true });
    }

    const decrypted = await v2.decryptVault(after);
    const sendsRes = await this.decryptV2Sends(v2, after.sends, account);
    account.lastSync = Date.now();
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      account,
      encryptedSync: after,
    });
    if (this.v2Session !== v2 || this.accountGeneration !== expectedGeneration) {
      throw new Error('会话已变化');
    }
    this.encryptedSync = after;
    this.keyRing = decrypted.orgKeys.size > 0
      ? { userKey: null, orgKeys: decrypted.orgKeys }
      : null;
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.organizations = decrypted.organizations;
    this.collections = decrypted.collections;
    this.sends = sendsRes.sends;
    this.v2VaultSkippedCount = decrypted.skippedItemsCount;
    this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
    this.v2SendSkippedCount = sendsRes.skippedCount;
    this.v2SendDecryptWarnings = sendsRes.warnings;
    this.syncPartialDecryptState();
    this.pruneStaleRepromptAuthorizations(expectedAccountKey);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  private async v2SaveItem(
    item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>,
    id?: string,
    options?: SaveItemOptions
  ): Promise<VaultStateSnapshot> {
    const v2 = this.v2Session;
    const sync = this.encryptedSync;
    if (!v2 || !sync) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const activeAccountKey = this.accountProfileKey(account.server, account.email);
    if (options?.expectedAccountKey && options.expectedAccountKey !== activeAccountKey) {
      throw new Error('V2_CONFLICT');
    }

    const userKeyId = account.userKeyId || v2.userKeyIdHex;
    if (userKeyId !== v2.userKeyIdHex) throw new Error('V2_CONFLICT');
    if (!item.name.trim() || item.organizationId || item.deletedDate) {
      throw new Error('无效的个人项目数据');
    }
    if (item.folderId) {
      if (!UUID_RE.test(item.folderId) || !(sync.folders || []).some((f) => f.id === item.folderId)) {
        throw new Error('V2_CONFLICT');
      }
    }

    const expectedRevisionDate =
      options?.expectedRevisionDate !== undefined
        ? options.expectedRevisionDate
        : (item.revisionDate ?? null);

    let existingRaw: RawCipher | undefined;
    let baseContent: V2ContentBlob = { name: '', notes: null, typeData: {}, fields: [], extra: {} };
    if (id) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      existingRaw = (sync.ciphers || []).find((c) => c.id === id);
      if (!existingRaw) throw new Error('V2_CONFLICT');
      // D03: Compare original snapshot metadata ONLY (never compare newly edited reprompt against existing reprompt!)
      if (
        existingRaw.deletedDate ||
        !existingRaw.revisionDate ||
        !expectedRevisionDate ||
        existingRaw.revisionDate !== expectedRevisionDate ||
        existingRaw.type !== item.type ||
        (existingRaw.archivedDate ?? null) !== (item.archivedDate ?? null)
      ) {
        throw new Error('V2_CONFLICT');
      }
      // D03 & D04: Require master password reprompt authorization when editing an already reprompt-protected item
      if (
        (existingRaw.reprompt ?? 0) > 0 &&
        !this.isItemRepromptAuthorized(activeAccountKey, id, existingRaw.revisionDate ?? null)
      ) {
        throw new Error('REPROMPT_REQUIRED: 编辑受保护项目前需要先验证主密码');
      }
      if (existingRaw.edit === false) {
        throw new Error('V2_WEB_EDIT');
      }
      // D03: For V2 attachment-bearing ciphers, verify existing key is a COSE key (so key is not rotated)
      if (existingRaw.attachments && existingRaw.attachments.length > 0) {
        if (!existingRaw.key) throw new Error('V2_WEB_EDIT');
        const unwrapped = await v2.unwrapItemKey(existingRaw.key);
        if (!('alg' in unwrapped)) {
          throw new Error('V2_WEB_EDIT');
        }
      }
      baseContent = await v2.openCipherContent(existingRaw as unknown as V2Cipher);
    } else if (expectedRevisionDate || item.archivedDate) {
      throw new Error('V2_CONFLICT');
    }

    const merged = mergeItemIntoV2Content(baseContent, item, Boolean(id));
    const { key, data } = await v2.sealCipherContent(merged, existingRaw?.key ?? undefined);

    const payload: Record<string, unknown> = {
      encryptedFor: sync.profile.id,
      encryptedByKeyId: userKeyId,
      type: item.type,
      favorite: Boolean(item.favorite),
      reprompt: item.reprompt ?? 0,
      key,
      data,
      lastKnownRevisionDate: id ? expectedRevisionDate : null,
      folderId: item.folderId ?? null,
    };
    if (item.archivedDate) {
      payload.archivedDate = item.archivedDate;
    }

    const runWrite = (onRequestSent?: () => void) =>
      this.applyV2Write({
        method: id ? 'PUT' : 'POST',
        path: id ? `/ciphers/${encodeURIComponent(id)}` : '/ciphers',
        body: payload,
        targetId: id,
        checkFolderId: item.folderId ?? null,
        onRequestSent,
        confirm: (resolvedId, before, after) => {
          const afterCipher = (after.ciphers || []).find((c) => c.id === resolvedId);
          const beforeCipher = (before.ciphers || []).find((c) => c.id === resolvedId);
          return Boolean(
            afterCipher &&
              afterCipher.data === data &&
              afterCipher.key === key &&
              afterCipher.type === item.type &&
              (afterCipher.reprompt ?? 0) === (item.reprompt ?? 0) &&
              Boolean(afterCipher.favorite) === Boolean(item.favorite) &&
              (afterCipher.folderId ?? null) === (item.folderId ?? null) &&
              !afterCipher.deletedDate &&
              Boolean(afterCipher.archivedDate) === Boolean(beforeCipher?.archivedDate) &&
              attachmentsPreserved(beforeCipher?.attachments, afterCipher.attachments)
          );
        },
      });

    if (!id) {
      const opId = await this.beginTrackedCreate(
        activeAccountKey,
        'create_item',
        item.name,
        (item.reprompt ?? 0) > 0
      );
      let postSent = false;
      try {
        const res = await runWrite(() => {
          postSent = true;
        });
        await this.completeTrackedCreate(opId);
        return res;
      } catch (err) {
        if (!postSent || this.isDefiniteClientRejection(err)) {
          await this.completeTrackedCreate(opId);
          throw err;
        }
        await this.markTrackedCreateUnconfirmed(opId);
        throw new Error('V2_WRITE_UNCONFIRMED: 结果待确认，请先同步核对后再重试');
      }
    }

    return runWrite();
  }

  async saveItem(
    item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>,
    id?: string,
    options?: SaveItemOptions
  ): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const activeAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    const expectedRevisionDate =
      options?.expectedRevisionDate !== undefined
        ? options.expectedRevisionDate
        : (item.revisionDate ?? null);

    if (this.v2Session) {
      if (item.organizationId) {
        if (!this.keyRing?.orgKeys.has(item.organizationId) || !this.encryptedSync) {
          throw new Error('未找到目标组织的加密密钥');
        }
        if (options?.expectedAccountKey && options.expectedAccountKey !== activeAccountKey) {
          throw new Error('V1_CONFLICT: 账号已切换，请重新加载后再保存');
        }
        const existingRaw = id
          ? this.encryptedSync.ciphers.find((c) => c.id === id)
          : undefined;
        if (id) {
          if (
            !existingRaw ||
            !expectedRevisionDate ||
            !existingRaw.revisionDate ||
            existingRaw.revisionDate !== expectedRevisionDate
          ) {
            throw new Error('V1_CONFLICT: 项目版本已过期，请重新同步并加载最新版本后再保存（本地草稿已保留）');
          }
          if (
            (existingRaw.reprompt ?? 0) > 0 &&
            !this.isItemRepromptAuthorized(activeAccountKey, id, existingRaw.revisionDate ?? null)
          ) {
            throw new Error('REPROMPT_REQUIRED: 编辑受保护项目前需要先验证主密码');
          }
        }
        const payload = await encryptCipherRequest(
          item,
          this.keyRing,
          existingRaw?.key ?? null,
          existingRaw?.login,
          {
            existingRaw: existingRaw ?? null,
            lastKnownRevisionDate: id ? expectedRevisionDate : null,
            isUpdate: Boolean(id),
          }
        );
        if (id) {
          try {
            const remote = await this.withValidToken((token, server) => getCipherApi(server, token, id));
            if (!remote.revisionDate || remote.revisionDate !== expectedRevisionDate) {
              throw new Error('V1_CONFLICT: 服务器上的项目已被其他会话修改，请重新同步并核对后再保存（本地草稿已保留）');
            }
          } catch (err) {
            const st = (err as { status?: number })?.status;
            if (st === 404) {
              throw new Error('V1_CONFLICT: 服务器上未找到该项目，请重新同步后再试');
            }
            if (st !== 405 && st !== 501) throw err;
          }
          try {
            await this.withValidToken((token, server) =>
              updateCipherApi(server, token, id, payload)
            );
          } catch (err) {
            const st = (err as { status?: number })?.status;
            if (st === 400 || st === 409) {
              throw new Error('V1_CONFLICT: 服务器拒绝保存过期版本，请重新同步后再试（本地草稿已保留）');
            }
            throw err;
          }
          return this.sync();
        }
        const opId = await this.beginTrackedCreate(
          activeAccountKey,
          'create_item',
          item.name,
          (item.reprompt ?? 0) > 0
        );
        try {
          await this.withValidToken((token, server) =>
            createOrgCipherApi(server, token, payload, item.collectionIds || [])
          );
          await this.completeTrackedCreate(opId);
          return this.sync();
        } catch (err) {
          if (this.isDefiniteClientRejection(err)) {
            await this.completeTrackedCreate(opId);
            throw err;
          }
          await this.markTrackedCreateUnconfirmed(opId);
          throw new Error('WRITE_UNCONFIRMED: 结果待确认，请先同步核对后再重试');
        }
      }
      return this.v2SaveItem(item, id, options);
    }
    if (!this.userKey || !this.keyRing || !this.encryptedSync) {
      throw new Error('密码库已锁定');
    }

    if (options?.expectedAccountKey && options.expectedAccountKey !== activeAccountKey) {
      throw new Error('V1_CONFLICT: 账号已切换，请重新加载后再保存');
    }

    const existingRaw = id
      ? this.encryptedSync.ciphers.find((c) => c.id === id)
      : undefined;

    if (id) {
      if (!existingRaw) {
        throw new Error('V1_CONFLICT: 项目不存在或已被删除，请重新同步后再试');
      }
      // D01: Require non-empty expectedRevisionDate matching local existingRaw.revisionDate
      if (
        !expectedRevisionDate ||
        !existingRaw.revisionDate ||
        existingRaw.revisionDate !== expectedRevisionDate
      ) {
        throw new Error('V1_CONFLICT: 项目已在其他设备更新，请重新同步并加载最新版本后再保存（本地草稿已保留）');
      }
      // D04: Require master password reprompt authorization before editing reprompt-protected item
      if (
        (existingRaw.reprompt ?? 0) > 0 &&
        !this.isItemRepromptAuthorized(activeAccountKey, id, existingRaw.revisionDate ?? null)
      ) {
        throw new Error('REPROMPT_REQUIRED: 编辑受保护项目前需要先验证主密码');
      }
    }

    // D01 & D02: Encrypt from verified existingRaw (preserves passwordHistory, passwordRevisionDate,
    // per-cipher key, fido2Credentials, and includes lastKnownRevisionDate on updates).
    const payload = await encryptCipherRequest(
      item,
      this.keyRing,
      existingRaw?.key,
      existingRaw?.login,
      {
        existingRaw: existingRaw ?? null,
        lastKnownRevisionDate: id ? expectedRevisionDate : null,
        isUpdate: Boolean(id),
      }
    );

    const mergePreservedRawFields = (returned: RawCipher, prev?: RawCipher): RawCipher => {
      if (!prev) return returned;
      return {
        ...prev,
        ...returned,
        creationDate: returned.creationDate ?? prev.creationDate,
        deletedDate: returned.deletedDate !== undefined ? returned.deletedDate : (prev.deletedDate ?? null),
        attachments: returned.attachments !== undefined ? returned.attachments : prev.attachments,
        organizationUseTotp:
          returned.organizationUseTotp !== undefined
            ? returned.organizationUseTotp
            : prev.organizationUseTotp,
        collectionIds: returned.collectionIds !== undefined ? returned.collectionIds : prev.collectionIds,
        organizationId:
          returned.organizationId !== undefined ? returned.organizationId : prev.organizationId,
        passwordHistory:
          returned.passwordHistory !== undefined
            ? returned.passwordHistory
            : ((payload.passwordHistory as RawCipher['passwordHistory']) ?? prev.passwordHistory ?? null),
      };
    };

    if (account.isDemo) {
      const now = new Date().toISOString();
      const rawCipher: RawCipher = mergePreservedRawFields(
        {
          ...(payload as unknown as RawCipher),
          id: id || `demo-${crypto.randomUUID().slice(0, 8)}`,
          revisionDate: now,
          creationDate: existingRaw?.creationDate || now,
          deletedDate: existingRaw?.deletedDate ?? null,
          edit: true,
          viewPassword: true,
        },
        existingRaw
      );

      const nextCiphers = id
        ? this.encryptedSync.ciphers.map((c) => (c.id === id ? rawCipher : c))
        : [...this.encryptedSync.ciphers, rawCipher];

      this.encryptedSync = { ...this.encryptedSync, ciphers: nextCiphers };
      await this.storage.localSet(KEYS.ENCRYPTED_SYNC, this.encryptedSync);
      const decrypted = await decryptSyncVault(this.encryptedSync, this.userKey);
      this.items = decrypted.items;
      this.trashedItems = decrypted.trashedItems;
      this.folders = decrypted.folders;
      this.pruneStaleRepromptAuthorizations(activeAccountKey);
      this.notifyVaultStateChanged();
      return this.getState();
    }

    let savedRaw: RawCipher;
    if (id) {
      // D01: Conservative remote revision pre-check so even servers that ignore lastKnownRevisionDate
      // cannot silently overwrite a newer remote cipher!
      try {
        const remoteCipher = await this.withValidToken((token, server) =>
          getCipherApi(server, token, id)
        );
        if (!remoteCipher.revisionDate || remoteCipher.revisionDate !== expectedRevisionDate) {
          throw new Error('V1_CONFLICT: 服务器上的项目已被其他会话修改，请重新同步并核对后再保存（本地草稿已保留）');
        }
      } catch (err) {
        const st = (err as { status?: number })?.status;
        if (st === 404) {
          throw new Error('V1_CONFLICT: 服务器上未找到该项目，请重新同步后再试');
        }
        if (st !== 405 && st !== 501) {
          throw err;
        }
      }

      try {
        savedRaw = await this.withValidToken((token, server) =>
          updateCipherApi(server, token, id, payload)
        );
      } catch (err) {
        const st = (err as { status?: number })?.status;
        if (st === 400 || st === 409) {
          throw new Error('V1_CONFLICT: 服务器拒绝保存过期版本，请重新同步后再试（本地草稿已保留）');
        }
        throw err;
      }
      savedRaw = mergePreservedRawFields(savedRaw, existingRaw);
    } else {
      // D06: Tracked item create with persisted unconfirmed record
      const opId = await this.beginTrackedCreate(
        activeAccountKey,
        'create_item',
        item.name,
        (item.reprompt ?? 0) > 0
      );
      try {
        savedRaw = item.organizationId
          ? await this.withValidToken((token, server) =>
              createOrgCipherApi(server, token, payload, item.collectionIds || [])
            )
          : await this.withValidToken((token, server) => createCipherApi(server, token, payload));
        await this.completeTrackedCreate(opId);
      } catch (err) {
        if (this.isDefiniteClientRejection(err)) {
          await this.completeTrackedCreate(opId);
          throw err;
        }
        await this.markTrackedCreateUnconfirmed(opId);
        throw new Error('WRITE_UNCONFIRMED: 结果待确认，请先同步核对后再重试');
      }
    }

    const nextCiphers = id
      ? this.encryptedSync.ciphers.map((c) => (c.id === id ? savedRaw : c))
      : [...this.encryptedSync.ciphers, savedRaw];

    const nextSync: SyncResponse = { ...this.encryptedSync, ciphers: nextCiphers };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey: activeAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    if (this.accountGeneration !== expectedGeneration || !this.userKey) {
      throw new Error('账号会话已切换');
    }
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(this.encryptedSync, this.userKey, this.getWebVaultBase(account));
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.organizations = decrypted.organizations;
    this.collections = decrypted.collections;
    this.pruneStaleRepromptAuthorizations(activeAccountKey);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async toggleFavorite(id: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (this.v2Session && this.encryptedSync) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      const old = (this.encryptedSync.ciphers || []).find((c) => c.id === id);
      if (!old || old.deletedDate) throw new Error('V2_CONFLICT');
      const nextFav = !old.favorite;
      return this.applyV2Write({
        method: 'PUT',
        path: `/ciphers/${encodeURIComponent(id)}/partial`,
        body: { favorite: nextFav, folderId: old.folderId ?? null },
        targetId: id,
        confirm: (resolvedId, before, after) => {
          const b = (before.ciphers || []).find((c) => c.id === resolvedId);
          const a = (after.ciphers || []).find((c) => c.id === resolvedId);
          return Boolean(
            b && a && b.key === a.key && b.data === a.data && (b.folderId ?? null) === (a.folderId ?? null) && Boolean(a.favorite) === nextFav
          );
        },
      });
    }
    const target = this.items.find((i) => i.id === id);
    if (!target) throw new Error('未找到该项目');
    const { id: _id, edit: _edit, viewPassword: _vp, ...rest } = target;
    return this.saveItem({ ...rest, favorite: !target.favorite }, id);
  }

  async setArchived(id: string, archived: boolean): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (this.v2Session && this.encryptedSync) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      const old = (this.encryptedSync.ciphers || []).find((c) => c.id === id);
      if (!old || old.deletedDate) throw new Error('V2_CONFLICT');
      return this.applyV2Write({
        method: 'PUT',
        path: `/ciphers/${encodeURIComponent(id)}/${archived ? 'archive' : 'unarchive'}`,
        targetId: id,
        confirm: (resolvedId, before, after) => {
          const b = (before.ciphers || []).find((c) => c.id === resolvedId);
          const a = (after.ciphers || []).find((c) => c.id === resolvedId);
          return Boolean(
            b && a && b.key === a.key && b.data === a.data && (b.folderId ?? null) === (a.folderId ?? null) && Boolean(a.archivedDate) === archived
          );
        },
      });
    }
    const sync = this.encryptedSync;
    const key = this.userKey;
    if (!key || !sync || !this.items.some(i => i.id === id)) throw new Error('项目不可用');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    if (!account.isDemo) {
      await this.withValidToken((token, server) => setArchiveApi(server, token, id, archived));
    }
    if (this.userKey !== key || this.encryptedSync !== sync || this.accountGeneration !== expectedGeneration) {
      throw new Error('状态已变化，请重新同步');
    }
    const archivedDate = archived ? new Date().toISOString() : null;
    const next = { ...sync, ciphers: sync.ciphers.map(c => c.id === id ? {...c, archivedDate} : c) };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: next,
    });
    if (this.userKey !== key || this.accountGeneration !== expectedGeneration) throw new Error('密码库已锁定');
    this.encryptedSync = next;
    this.items = this.items.map(i => i.id === id ? {...i, archivedDate} : i);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async deleteItem(id: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    const rawTarget = this.encryptedSync?.ciphers.find((c) => c.id === id);
    if (
      rawTarget &&
      (rawTarget.reprompt ?? 0) > 0 &&
      !this.isItemRepromptAuthorized(expectedAccountKey, id, rawTarget.revisionDate ?? null)
    ) {
      throw new Error('REPROMPT_REQUIRED: 删除受保护项目前需要先验证主密码');
    }
    if (this.v2Session && this.encryptedSync) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      const old = (this.encryptedSync.ciphers || []).find((c) => c.id === id);
      if (!old || old.deletedDate) throw new Error('V2_CONFLICT');
      return this.applyV2Write({
        method: 'PUT',
        path: `/ciphers/${encodeURIComponent(id)}/delete`,
        targetId: id,
        confirm: (resolvedId, before, after) => {
          const b = (before.ciphers || []).find((c) => c.id === resolvedId);
          const a = (after.ciphers || []).find((c) => c.id === resolvedId);
          return Boolean(
            b && a && b.key === a.key && b.data === a.data && (b.folderId ?? null) === (a.folderId ?? null) && Boolean(a.deletedDate)
          );
        },
      });
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    if (!account.isDemo) {
      try {
        await this.withValidToken((token, server) => softDeleteCipherApi(server, token, id));
      } catch (err) {
        if ((err as Error & { status?: number })?.status !== 404) throw err;
      }
    }

    const nowIso = new Date().toISOString();
    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      ciphers: this.encryptedSync.ciphers.map((c) =>
        c.id === id ? { ...c, deletedDate: nowIso } : c
      ),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    if (this.accountGeneration !== expectedGeneration || !this.userKey) {
      throw new Error('账号会话已切换');
    }
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(this.encryptedSync, this.userKey, this.getWebVaultBase(account));
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.pruneStaleRepromptAuthorizations(expectedAccountKey);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async restoreItem(id: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (this.v2Session && this.encryptedSync) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      const old = (this.encryptedSync.ciphers || []).find((c) => c.id === id);
      if (!old || !old.deletedDate) throw new Error('V2_CONFLICT');
      return this.applyV2Write({
        method: 'PUT',
        path: `/ciphers/${encodeURIComponent(id)}/restore`,
        targetId: id,
        confirm: (resolvedId, before, after) => {
          const b = (before.ciphers || []).find((c) => c.id === resolvedId);
          const a = (after.ciphers || []).find((c) => c.id === resolvedId);
          return Boolean(
            b && a && b.key === a.key && b.data === a.data && (b.folderId ?? null) === (a.folderId ?? null) && !a.deletedDate
          );
        },
      });
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    if (!account.isDemo) {
      await this.withValidToken((token, server) => restoreCipherApi(server, token, id));
    }

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      ciphers: this.encryptedSync.ciphers.map((c) =>
        c.id === id ? { ...c, deletedDate: null } : c
      ),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    if (this.accountGeneration !== expectedGeneration || !this.userKey) {
      throw new Error('账号会话已切换');
    }
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(this.encryptedSync, this.userKey, this.getWebVaultBase(account));
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.pruneStaleRepromptAuthorizations(expectedAccountKey);
    this.notifyVaultStateChanged();
    return this.getState();
  }

  private async resolveExistingCipherKey(existingRaw: RawCipher): Promise<SymmetricCryptoKey> {
    if (!this.keyRing) throw new Error('密码库已锁定');
    const baseKey = existingRaw.organizationId
      ? this.keyRing.orgKeys.get(existingRaw.organizationId)
      : this.keyRing.userKey;
    if (!baseKey) throw new Error('未找到目标组织的加密密钥');
    if (existingRaw.key) {
      const rawBytes = await decryptToBytes(existingRaw.key, baseKey);
      return makeSymmetricKeyFromBytes(rawBytes);
    }
    return baseKey;
  }

  async uploadAttachment(
    cipherId: string,
    fileName: string,
    fileBase64: string
  ): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked() || !this.encryptedSync) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');

    const existingRaw = this.encryptedSync.ciphers.find((c) => c.id === cipherId);
    if (!existingRaw) throw new Error('未找到目标项目');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    if (
      (existingRaw.reprompt ?? 0) > 0 &&
      !this.isItemRepromptAuthorized(expectedAccountKey, cipherId, existingRaw.revisionDate ?? null)
    ) {
      throw new Error('REPROMPT_REQUIRED: 上传受保护项目附件前需要先验证主密码');
    }

    const fileBytes = fromBase64(fileBase64);
    if (fileBytes.length > 25 * 1024 * 1024) {
      throw new Error('浏览器插件附件上限为 25 MB，更大文件请使用桌面端或 App');
    }

    let encFileName: string;
    let encAttKey: string;
    let encBlob: Uint8Array;

    if (this.v2Session && !existingRaw.organizationId) {
      const encrypted = await encryptV2Attachment(
        this.v2Session,
        existingRaw,
        fileName || 'attachment.bin',
        fileBytes
      );
      encFileName = encrypted.encryptedFileName;
      encAttKey = encrypted.encryptedKey;
      encBlob = encrypted.encryptedBlob;
    } else {
      if (!this.keyRing) throw new Error('缺少加密密钥，无法加密附件');
      const cipherKey = await this.resolveExistingCipherKey(existingRaw);
      const attKey = generateSymmetricKey();
      try {
        encAttKey = await encryptBytes(attKey.raw, cipherKey);
        encFileName = await encryptString(fileName || 'attachment.bin', cipherKey);
        encBlob = await encryptBinaryBuffer(fileBytes, attKey);
      } finally {
        zeroize(attKey.raw);
        zeroize(attKey.encKey);
        zeroize(attKey.macKey);
      }
    }

    const updatedRaw = await this.withValidToken((token, server) =>
      uploadAttachmentApi(server, token, cipherId, encFileName, encAttKey, encBlob)
    );

    if (this.v2Session) {
      if (updatedRaw && updatedRaw.id === cipherId) {
        const nextSync: SyncResponse = {
          ...this.encryptedSync,
          ciphers: this.encryptedSync.ciphers.map((c) =>
            c.id === cipherId
              ? {
                  ...c,
                  ...updatedRaw,
                  key: updatedRaw.key ?? c.key,
                  data: updatedRaw.data ?? c.data,
                }
              : c
          ),
        };
        await this.commitActiveAccountSnapshot({
          expectedAccountKey,
          expectedGeneration,
          encryptedSync: nextSync,
        });
        this.encryptedSync = nextSync;
      }
      try {
        return await this.sync();
      } catch {
        const decrypted = await this.v2Session.decryptVault(this.encryptedSync);
        this.items = decrypted.items;
        this.trashedItems = decrypted.trashedItems;
        this.folders = decrypted.folders;
        this.organizations = decrypted.organizations;
        this.collections = decrypted.collections;
        this.v2VaultSkippedCount = decrypted.skippedItemsCount;
        this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
        this.syncPartialDecryptState();
        this.notifyVaultStateChanged();
        return this.getState();
      }
    }

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      ciphers: this.encryptedSync.ciphers.map((c) => (c.id === cipherId ? updatedRaw : c)),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey!,
      this.getWebVaultBase(account)
    );
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.organizations = decrypted.organizations;
    this.collections = decrypted.collections;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async downloadAttachment(
    cipherId: string,
    attachmentId: string
  ): Promise<{ fileName: string; dataBase64: string }> {
    await this.ensureHydrated();
    if (!this.isUnlocked() || !this.encryptedSync) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const existingRaw = this.encryptedSync.ciphers.find((c) => c.id === cipherId);
    if (!existingRaw) throw new Error('未找到目标项目');
    const accountKey = this.accountProfileKey(account.server, account.email);
    if (
      (existingRaw.reprompt ?? 0) > 0 &&
      !this.isItemRepromptAuthorized(accountKey, cipherId, existingRaw.revisionDate ?? null)
    ) {
      throw new Error('REPROMPT_REQUIRED: 下载受保护项目附件前需要先验证主密码');
    }

    const info = await this.withValidToken((token, server) =>
      getAttachmentDownloadInfoApi(server, token, cipherId, attachmentId)
    );
    const url = typeof info.url === 'string' ? info.url : '';
    if (!url) throw new Error('服务器未返回附件下载地址');

    const encName =
      (typeof info.fileName === 'string' ? info.fileName : null) ??
      existingRaw.attachments?.find((a) => a.id === attachmentId)?.fileName ??
      null;
    const attKeyEnc =
      (typeof info.key === 'string' ? info.key : null) ??
      existingRaw.attachments?.find((a) => a.id === attachmentId)?.key ??
      null;
    const encBlob = await downloadBinaryUrlApi(url, account.server);

    let fileName: string;
    let plain: Uint8Array;

    if (this.v2Session && !existingRaw.organizationId) {
      const decrypted = await decryptV2Attachment(
        this.v2Session,
        existingRaw,
        encName,
        attKeyEnc,
        encBlob
      );
      fileName = decrypted.fileName;
      plain = decrypted.bytes;
    } else {
      if (!this.keyRing) throw new Error('缺少加密密钥，无法解密附件');
      const cipherKey = await this.resolveExistingCipherKey(existingRaw);
      fileName = (await decryptToString(encName, cipherKey)) || 'attachment.bin';
      let decryptKey = cipherKey;
      if (attKeyEnc) {
        const kb = await decryptToBytes(attKeyEnc, cipherKey);
        decryptKey = makeSymmetricKeyFromBytes(kb);
      }
      plain = await decryptBinaryBuffer(encBlob, decryptKey);
    }

    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    return { fileName, dataBase64: toBase64(plain) };
  }

  async deleteAttachment(cipherId: string, attachmentId: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked() || !this.encryptedSync) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    const existingRaw = this.encryptedSync.ciphers.find((c) => c.id === cipherId);
    if (
      existingRaw &&
      (existingRaw.reprompt ?? 0) > 0 &&
      !this.isItemRepromptAuthorized(expectedAccountKey, cipherId, existingRaw.revisionDate ?? null)
    ) {
      throw new Error('REPROMPT_REQUIRED: 删除受保护项目附件前需要先验证主密码');
    }

    await this.withValidToken((token, server) =>
      deleteAttachmentApi(server, token, cipherId, attachmentId)
    );

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      ciphers: this.encryptedSync.ciphers.map((c) =>
        c.id === cipherId
          ? { ...c, attachments: (c.attachments || []).filter((a) => a.id !== attachmentId) }
          : c
      ),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    this.encryptedSync = nextSync;

    if (this.v2Session) {
      try {
        return await this.sync();
      } catch {
        const decrypted = await this.v2Session.decryptVault(this.encryptedSync);
        this.items = decrypted.items;
        this.trashedItems = decrypted.trashedItems;
        this.folders = decrypted.folders;
        this.organizations = decrypted.organizations;
        this.collections = decrypted.collections;
        this.v2VaultSkippedCount = decrypted.skippedItemsCount;
        this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
        this.syncPartialDecryptState();
        this.notifyVaultStateChanged();
        return this.getState();
      }
    }

    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey!,
      this.getWebVaultBase(account)
    );
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.organizations = decrypted.organizations;
    this.collections = decrypted.collections;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async createFolder(name: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const trimmed = name.trim();
    if (!trimmed) throw new Error('文件夹名称不能为空');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    if (this.v2Session && this.encryptedSync) {
      const userKeyId = account.userKeyId || this.v2Session.userKeyIdHex;
      const encName = await this.v2Session.encryptFolderName(trimmed);
      const opId = await this.beginTrackedCreate(expectedAccountKey, 'create_folder', trimmed);
      let postSent = false;
      try {
        const res = await this.applyV2Write({
          method: 'POST',
          path: '/folders',
          body: { name: encName, encryptedByKeyId: userKeyId },
          isFolderOp: true,
          onRequestSent: () => {
            postSent = true;
          },
          confirm: (resolvedId, _before, after) =>
            Boolean((after.folders || []).find((f) => f.id === resolvedId && f.name === encName)),
        });
        await this.completeTrackedCreate(opId);
        return res;
      } catch (err) {
        if (!postSent || this.isDefiniteClientRejection(err)) {
          await this.completeTrackedCreate(opId);
          throw err;
        }
        await this.markTrackedCreateUnconfirmed(opId);
        throw new Error('V2_WRITE_UNCONFIRMED: 结果待确认，请先同步核对后再重试');
      }
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    const encName = await encryptString(trimmed, this.userKey);

    let newFolder = { id: `folder-${crypto.randomUUID().slice(0, 8)}`, name: encName };
    if (!account.isDemo) {
      const opId = await this.beginTrackedCreate(expectedAccountKey, 'create_folder', trimmed);
      try {
        newFolder = await this.withValidToken((token, server) =>
          createFolderApi(server, token, encName)
        );
        await this.completeTrackedCreate(opId);
      } catch (err) {
        if (this.isDefiniteClientRejection(err)) {
          await this.completeTrackedCreate(opId);
          throw err;
        }
        await this.markTrackedCreateUnconfirmed(opId);
        throw new Error('WRITE_UNCONFIRMED: 结果待确认，请先同步核对后再重试');
      }
    }

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      folders: [...(this.encryptedSync.folders || []), newFolder],
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    if (this.accountGeneration !== expectedGeneration || !this.userKey) {
      throw new Error('账号会话已切换');
    }
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.folders = decrypted.folders;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async renameFolder(id: string, name: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const trimmed = name.trim();
    if (!trimmed) throw new Error('文件夹名称不能为空');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    if (this.v2Session && this.encryptedSync) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      if (!(this.encryptedSync.folders || []).some((f) => f.id === id)) throw new Error('V2_CONFLICT');
      const userKeyId = account.userKeyId || this.v2Session.userKeyIdHex;
      const encName = await this.v2Session.encryptFolderName(trimmed);
      return this.applyV2Write({
        method: 'PUT',
        path: `/folders/${encodeURIComponent(id)}`,
        body: { name: encName, encryptedByKeyId: userKeyId },
        targetId: id,
        isFolderOp: true,
        confirm: (resolvedId, _before, after) =>
          Boolean((after.folders || []).find((f) => f.id === resolvedId && f.name === encName)),
      });
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    const encName = await encryptString(trimmed, this.userKey);
    if (!account.isDemo) {
      await this.withValidToken((token, server) => renameFolderApi(server, token, id, encName));
    }
    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      folders: (this.encryptedSync.folders || []).map((f) =>
        f.id === id ? { ...f, name: encName } : f
      ),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    if (this.accountGeneration !== expectedGeneration || !this.userKey) {
      throw new Error('账号会话已切换');
    }
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.folders = decrypted.folders;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async deleteFolder(id: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    if (this.v2Session && this.encryptedSync) {
      if (!UUID_RE.test(id)) throw new Error('V2_CONFLICT');
      if (!(this.encryptedSync.folders || []).some((f) => f.id === id)) throw new Error('V2_CONFLICT');
      return this.applyV2Write({
        method: 'DELETE',
        path: `/folders/${encodeURIComponent(id)}`,
        targetId: id,
        isFolderOp: true,
        confirm: (resolvedId, _before, after) =>
          !(after.folders || []).some((f) => f.id === resolvedId) &&
          (after.ciphers || []).every((c) => c.folderId !== resolvedId),
      });
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    if (!account.isDemo) {
      await this.withValidToken((token, server) => deleteFolderApi(server, token, id));
    }
    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      folders: (this.encryptedSync.folders || []).filter((f) => f.id !== id),
      ciphers: (this.encryptedSync.ciphers || []).map((c) =>
        c.folderId === id ? { ...c, folderId: null } : c
      ),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    if (this.accountGeneration !== expectedGeneration || !this.userKey) {
      throw new Error('账号会话已切换');
    }
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.items = decrypted.items;
    this.trashedItems = decrypted.trashedItems;
    this.folders = decrypted.folders;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async shareItemToOrg(
    itemId: string,
    organizationId: string,
    collectionIds: string[]
  ): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked() || !this.encryptedSync) throw new Error('密码库已锁定');
    if (!this.keyRing?.orgKeys.has(organizationId)) {
      throw new Error('未找到目标组织的加密密钥');
    }
    const existing = this.items.find((i) => i.id === itemId);
    if (!existing) throw new Error('未找到目标项目');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (account && (existing.reprompt ?? 0) > 0) {
      const accountKey = this.accountProfileKey(account.server, account.email);
      if (!this.isItemRepromptAuthorized(accountKey, itemId, existing.revisionDate ?? null)) {
        throw new Error('REPROMPT_REQUIRED: 共享受保护项目前需要先验证主密码');
      }
    }
    const sharedItem: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'> = {
      ...existing,
      organizationId,
      collectionIds,
    };
    const payload = await encryptCipherRequest(sharedItem, this.keyRing, null);
    await this.withValidToken((token, server) =>
      shareCipherApi(server, token, itemId, payload, collectionIds)
    );
    return this.sync();
  }

  async updateItemCollections(
    itemId: string,
    collectionIds: string[]
  ): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked() || !this.encryptedSync) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const existing = this.items.find((i) => i.id === itemId);
    const rawTarget = this.encryptedSync.ciphers.find((c) => c.id === itemId);
    const repromptLevel = existing?.reprompt ?? rawTarget?.reprompt ?? 0;
    if (repromptLevel > 0) {
      const accountKey = this.accountProfileKey(account.server, account.email);
      const revDate = existing?.revisionDate ?? rawTarget?.revisionDate ?? null;
      this.requireItemRepromptAuthorized(
        accountKey,
        itemId,
        revDate,
        'REPROMPT_REQUIRED: 修改受保护项目的集合前需要先验证主密码'
      );
    }
    await this.withValidToken((token, server) =>
      updateCipherCollectionsApi(server, token, itemId, collectionIds)
    );
    return this.sync();
  }

  async createTextSend(params: CreateTextSendPayload): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    if (this.v2Session && this.encryptedSync) {
      const v2 = this.v2Session;
      const { payload } = await encryptNewTextSend({
        ...params,
        wrapSeed: (seed) => v2.encryptBytes(seed),
      });
      const savedSend = await this.withValidToken((token, server) =>
        createSendApi(server, token, payload)
      );
      const nextSync: SyncResponse = {
        ...this.encryptedSync,
        sends: [savedSend, ...(this.encryptedSync.sends || [])],
      };
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        encryptedSync: nextSync,
      });
      this.encryptedSync = nextSync;
      const sendsRes = await this.decryptV2Sends(v2, this.encryptedSync.sends, account);
      this.sends = sendsRes.sends;
      this.v2SendSkippedCount = sendsRes.skippedCount;
      this.v2SendDecryptWarnings = sendsRes.warnings;
      this.syncPartialDecryptState();
      this.notifyVaultStateChanged();
      return this.getState();
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    const { payload } = await encryptNewTextSend({
      ...params,
      userKey: this.userKey,
    });

    let savedSend: RawSend;
    if (account.isDemo) {
      const randId = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
      savedSend = {
        id: `demo-send-${randId.slice(0, 8)}`,
        accessId: randId,
        type: SendType.Text,
        name: String(payload.name),
        notes: (payload.notes as string | null) ?? null,
        key: String(payload.key),
        text: payload.text as RawSend['text'],
        accessCount: 0,
        maxAccessCount: (payload.maxAccessCount as number | null) ?? null,
        deletionDate: String(payload.deletionDate),
        expirationDate: null,
        password: (payload.password as string | null) ?? null,
        disabled: false,
        hideEmail: Boolean(payload.hideEmail),
      };
    } else {
      savedSend = await this.withValidToken((token, server) =>
        createSendApi(server, token, payload)
      );
    }

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      sends: [savedSend, ...(this.encryptedSync.sends || [])],
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.sends = decrypted.sends;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async createFileSend(params: CreateFileSendPayload): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    if (this.v2Session && this.encryptedSync) {
      const v2 = this.v2Session;
      const bin = atob(params.fileBase64);
      const fileBytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) fileBytes[i] = bin.charCodeAt(i);
      if (fileBytes.length > 25 * 1024 * 1024) {
        throw new Error('浏览器插件文件 Send 上限为 25 MB，更大文件请使用桌面端或 App');
      }
      const { metadata, encryptedBlob, encryptedFileName } = await encryptNewFileSend({
        name: params.name,
        fileName: params.fileName,
        fileBytes,
        notes: params.notes,
        deletionHours: params.deletionHours,
        maxAccessCount: params.maxAccessCount,
        password: params.password,
        hideEmail: params.hideEmail,
        wrapSeed: (seed) => v2.encryptBytes(seed),
      });
      const savedSend = await this.withValidToken((token, server) =>
        createFileSendApi(server, token, metadata, encryptedBlob, encryptedFileName)
      );
      const nextSync: SyncResponse = {
        ...this.encryptedSync,
        sends: [savedSend, ...(this.encryptedSync.sends || [])],
      };
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        encryptedSync: nextSync,
      });
      this.encryptedSync = nextSync;
      const sendsRes = await this.decryptV2Sends(v2, this.encryptedSync.sends, account);
      this.sends = sendsRes.sends;
      this.v2SendSkippedCount = sendsRes.skippedCount;
      this.v2SendDecryptWarnings = sendsRes.warnings;
      this.syncPartialDecryptState();
      this.notifyVaultStateChanged();
      return this.getState();
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    const bin = atob(params.fileBase64);
    const fileBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) fileBytes[i] = bin.charCodeAt(i);
    if (fileBytes.length > 25 * 1024 * 1024) {
      throw new Error('浏览器插件文件 Send 上限为 25 MB，更大文件请使用桌面端或 App');
    }

    const { metadata, encryptedBlob, encryptedFileName } = await encryptNewFileSend({
      name: params.name,
      fileName: params.fileName,
      fileBytes,
      notes: params.notes,
      deletionHours: params.deletionHours,
      maxAccessCount: params.maxAccessCount,
      password: params.password,
      hideEmail: params.hideEmail,
      userKey: this.userKey,
    });

    const savedSend = await this.withValidToken((token, server) =>
      createFileSendApi(server, token, metadata, encryptedBlob, encryptedFileName)
    );

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      sends: [savedSend, ...(this.encryptedSync.sends || [])],
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.sends = decrypted.sends;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async refreshSends(): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    if (this.v2Session && this.encryptedSync) {
      const latestSends = await this.withValidToken((token, server) =>
        listSendsApi(server, token)
      );
      const nextSync: SyncResponse = { ...this.encryptedSync, sends: latestSends };
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        encryptedSync: nextSync,
      });
      this.encryptedSync = nextSync;
      const sendsRes = await this.decryptV2Sends(this.v2Session, latestSends, account);
      this.sends = sendsRes.sends;
      this.v2SendSkippedCount = sendsRes.skippedCount;
      this.v2SendDecryptWarnings = sendsRes.warnings;
      this.syncPartialDecryptState();
      this.notifyVaultStateChanged();
      return this.getState();
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    if (account.isDemo) {
      return this.getState();
    }

    const latestSends = await this.withValidToken((token, server) =>
      listSendsApi(server, token)
    );
    const nextSync: SyncResponse = { ...this.encryptedSync, sends: latestSends };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.sends = decrypted.sends;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  async deleteSend(id: string): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;
    if (this.v2Session && this.encryptedSync) {
      try {
        await this.withValidToken((token, server) => deleteSendApi(server, token, id));
      } catch (err) {
        if ((err as Error & { status?: number })?.status !== 404) throw err;
      }
      const nextSync: SyncResponse = {
        ...this.encryptedSync,
        sends: (this.encryptedSync.sends || []).filter((s) => s.id !== id),
      };
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        encryptedSync: nextSync,
      });
      this.encryptedSync = nextSync;
      const sendsRes = await this.decryptV2Sends(this.v2Session, this.encryptedSync.sends, account);
      this.sends = sendsRes.sends;
      this.v2SendSkippedCount = sendsRes.skippedCount;
      this.v2SendDecryptWarnings = sendsRes.warnings;
      this.syncPartialDecryptState();
      this.notifyVaultStateChanged();
      return this.getState();
    }
    if (!this.userKey || !this.encryptedSync) throw new Error('密码库已锁定');

    if (!account.isDemo) {
      try {
        await this.withValidToken((token, server) => deleteSendApi(server, token, id));
      } catch (err) {
        // If already deleted on server (404), still clean up local cache gracefully
        if ((err as Error & { status?: number })?.status !== 404) throw err;
      }
    }

    const nextSync: SyncResponse = {
      ...this.encryptedSync,
      sends: (this.encryptedSync.sends || []).filter((s) => s.id !== id),
    };
    await this.commitActiveAccountSnapshot({
      expectedAccountKey,
      expectedGeneration,
      encryptedSync: nextSync,
    });
    this.encryptedSync = nextSync;
    const decrypted = await decryptSyncVault(
      this.encryptedSync,
      this.userKey,
      this.getWebVaultBase(account)
    );
    this.sends = decrypted.sends;
    this.notifyVaultStateChanged();
    return this.getState();
  }

  // --- Login with Device (Push Approval List & RSA-OAEP-SHA1 Response) ---

  async listPendingAuthRequests(): Promise<IncomingAuthRequest[]> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account || account.isDemo) return [];

    const rawList = await this.withValidToken((token, server) =>
      listPendingAuthRequestsApi(server, token)
    );
    const out: IncomingAuthRequest[] = [];
    for (const r of rawList) {
      // Vaultwarden serializes pending requests as `requestApproved: false, responseDate: null`.
      // Only skip entries that are already approved or have a non-empty responseDate.
      const approved = r.requestApproved ?? r.RequestApproved;
      const responseDate = r.responseDate ?? r.ResponseDate;
      if (approved === true || (typeof responseDate === 'string' && responseDate.trim().length > 0)) {
        continue;
      }
      const id = String(r.id ?? r.Id ?? '');
      const publicKey = String(r.publicKey ?? r.PublicKey ?? '');
      if (!id || !publicKey) continue;
      const requestDeviceType = String(r.requestDeviceType ?? r.RequestDeviceType ?? '');
      const requestIpAddress = String(r.requestIpAddress ?? r.RequestIpAddress ?? '');
      const creationDate = String(r.creationDate ?? r.CreationDate ?? '');
      const fingerprintPhrase = await computeAuthFingerprintPhrase(
        account.email.trim().toLowerCase(),
        publicKey
      );
      out.push({
        id,
        publicKey,
        requestDeviceType,
        requestIpAddress,
        creationDate,
        fingerprintPhrase,
      });
    }
    out.sort((a, b) => b.creationDate.localeCompare(a.creationDate));
    return out;
  }

  async respondAuthRequest(
    requestId: string,
    publicKey: string,
    approved: boolean
  ): Promise<{ ok: boolean; approved: boolean }> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');
    const fallbackDeviceId = await this.getOrCreateDeviceId();
    let encryptedKey = '';
    if (approved) {
      if (this.v2Session) {
        encryptedKey = await encapsulateUserKeyForAuthRequest(this.v2Session, publicKey);
      } else if (this.userKey) {
        encryptedKey = await rsaOaepSha1Encrypt(publicKey.trim(), this.userKey.raw);
      } else {
        throw new Error('密码库已锁定');
      }
    }
    await this.withValidToken((token, server) => {
      let deviceId = fallbackDeviceId;
      try {
        const seg = token.split('.')[1];
        if (seg) {
          const padded = seg.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (seg.length % 4)) % 4);
          const claims = JSON.parse(atob(padded)) as { device?: string };
          if (claims.device) deviceId = claims.device;
        }
      } catch {
        // fallback
      }
      return respondAuthRequestApi(server, token, deviceId, requestId, encryptedKey, approved);
    });
    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    return { ok: true, approved };
  }

  // --- Vault-Stored Passkey (FIDO2) Query & Signing (Private keys NEVER leave Background!) ---

  async queryPasskeysForSite(params: {
    pageUrl: string;
    rpId: string;
    allowCredentialIds: string[];
  }): Promise<{
    status: 'logged_out' | 'locked' | 'unlocked';
    enabled: boolean;
    matches: PasskeyMatchSummary[];
  }> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const settings = await this.getSettings();
    if (!account) return { status: 'logged_out', enabled: settings.passkeyAutofill, matches: [] };
    if (!this.isUnlocked()) return { status: 'locked', enabled: settings.passkeyAutofill, matches: [] };
    if (!settings.passkeyAutofill) return { status: 'unlocked', enabled: false, matches: [] };

    let pageHost = '';
    try {
      pageHost = new URL(params.pageUrl).hostname.toLowerCase();
    } catch {
      return { status: 'unlocked', enabled: true, matches: [] };
    }

    const effectiveRpId = (params.rpId || pageHost).trim().toLowerCase();
    if (!isValidRpIdForHost(effectiveRpId, pageHost)) {
      return { status: 'unlocked', enabled: true, matches: [] };
    }

    const allowSet = new Set(params.allowCredentialIds.filter(Boolean));
    const matches: PasskeyMatchSummary[] = [];
    const activeAccountKey = this.accountProfileKey(account.server, account.email);

    for (const item of this.items) {
      if (item.type !== CipherType.Login || !item.login?.fido2Credentials?.length) continue;
      if (
        (item.reprompt ?? 0) > 0 &&
        !this.isItemRepromptAuthorized(activeAccountKey, item.id, item.revisionDate ?? null)
      ) {
        continue;
      }
      for (const cred of item.login.fido2Credentials) {
        const credRp = cred.rpId.trim().toLowerCase();
        // Match exact RP ID or valid suffix relationship on the verified host
        if (credRp !== effectiveRpId && !isValidRpIdForHost(credRp, pageHost)) continue;
        if (credRp !== effectiveRpId && allowSet.size === 0) continue;

        if (allowSet.size > 0) {
          try {
            const rawIdB64Url = uint8ArrayToBase64Url(parseBitwardenCredentialId(cred.credentialId));
            if (!allowSet.has(rawIdB64Url)) continue;
          } catch {
            continue;
          }
        } else if (cred.discoverable === 'false') {
          continue;
        }

        matches.push({
          itemId: item.id,
          itemName: item.name,
          credentialId: cred.credentialId,
          userName: cred.userName || item.login.username || '',
          userDisplayName: cred.userDisplayName || cred.userName || item.name,
          rpId: cred.rpId,
          rpName: cred.rpName || item.name,
        });
      }
    }

    return { status: 'unlocked', enabled: true, matches };
  }

  async signPasskeyForSite(params: {
    pageUrl: string;
    itemId: string;
    credentialId: string;
    rpId: string;
    challengeB64Url: string;
    origin: string;
    crossOrigin?: boolean;
  }): Promise<SignedPasskeyAssertion> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');

    const pageParsed = new URL(params.pageUrl);
    if (pageParsed.origin !== params.origin) {
      throw new Error('安全拦截：Passkey 签名来源与当前标签页不匹配');
    }

    let item = this.items.find((i) => i.id === params.itemId);
    let cred = item?.login?.fido2Credentials?.find(
      (c) => c.credentialId === params.credentialId
    );
    if (!item || !cred) {
      throw new Error('未找到指定的 Passkey 凭据');
    }
    const signAccount = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (signAccount && (item.reprompt ?? 0) > 0) {
      const signAccountKey = this.accountProfileKey(signAccount.server, signAccount.email);
      if (!this.isItemRepromptAuthorized(signAccountKey, item.id, item.revisionDate ?? null)) {
        throw new Error('REPROMPT_REQUIRED: 该通行密钥已启用主密码二次确认，请先验证主密码');
      }
    }

    if (!isValidRpIdForHost(cred.rpId, pageParsed.hostname)) {
      throw new Error('安全拦截：Passkey RP ID 与当前网站域名不匹配');
    }

    // Official Bitwarden behavior: if counter > 0, sync latest counter first,
    // increment it by +1, and persist back to server so sites like GitHub never
    // reject with SignCountVerificationError ("Authentication failed.").
    let currentCounter = Number(cred.counter) || 0;
    if (currentCounter > 0) {
      try {
        await this.sync();
        const refreshedItem = this.items.find((i) => i.id === params.itemId);
        const refreshedCred = refreshedItem?.login?.fido2Credentials?.find(
          (c) => c.credentialId === params.credentialId
        );
        if (refreshedItem && refreshedCred) {
          item = refreshedItem;
          cred = refreshedCred;
          currentCounter = Number(cred.counter) || currentCounter;
        }
      } catch {
        // Offline / sync failed: still increment locally so signCount advances
      }
    }

    const nextCounter = currentCounter > 0 ? currentCounter + 1 : 0;

    if (nextCounter > 0 && this.encryptedSync) {
      cred.counter = String(nextCounter);
      const rawCipher = this.encryptedSync.ciphers.find((c) => c.id === item!.id);
      if (this.v2Session && rawCipher?.key && rawCipher?.data) {
        try {
          const content = await this.v2Session.openCipherContent(rawCipher as unknown as V2Cipher);
          const fido2List = Array.isArray(content.typeData.fido2Credentials)
            ? (content.typeData.fido2Credentials as Array<Record<string, unknown>>)
            : [];
          const updatedFido2 = fido2List.map((fc) =>
            fc.credentialId === cred!.credentialId ? { ...fc, counter: String(nextCounter) } : fc
          );
          content.typeData = { ...content.typeData, fido2Credentials: updatedFido2 };
          const { key, data } = await this.v2Session.sealCipherContent(content, rawCipher.key);
          const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
          const userKeyId = account?.userKeyId || this.v2Session.userKeyIdHex;
          const payload: Record<string, unknown> = {
            encryptedFor: this.encryptedSync.profile.id,
            encryptedByKeyId: userKeyId,
            type: rawCipher.type,
            favorite: Boolean(rawCipher.favorite),
            reprompt: rawCipher.reprompt ?? 0,
            key,
            data,
            lastKnownRevisionDate: rawCipher.revisionDate ?? null,
            folderId: rawCipher.folderId ?? null,
          };
          if (rawCipher.archivedDate) payload.archivedDate = rawCipher.archivedDate;
          await this.withValidToken((token, server) =>
            v2RequestApi(server, token, 'PUT', `/ciphers/${encodeURIComponent(item!.id)}`, payload)
          );
        } catch {
          // Proceed with signing using nextCounter even if background persistence fails
        }
      } else if (this.keyRing && rawCipher?.login?.fido2Credentials?.length) {
        try {
          const cipherKey = await this.resolveExistingCipherKey(rawCipher);
          const encCounter = await encryptString(String(nextCounter), cipherKey);
          const updatedFido2 = await Promise.all(
            rawCipher.login.fido2Credentials.map(async (fc) => {
              const decId = await decryptToString(fc.credentialId, cipherKey).catch(() => '');
              return decId === cred!.credentialId ? { ...fc, counter: encCounter } : fc;
            })
          );
          const updatedRawLogin = { ...rawCipher.login, fido2Credentials: updatedFido2 };
          const { id: _id, edit: _e, viewPassword: _vp, ...rest } = item;
          const payload = await encryptCipherRequest(
            rest,
            this.keyRing,
            rawCipher.key,
            updatedRawLogin,
            {
              existingRaw: rawCipher,
              lastKnownRevisionDate: rawCipher.revisionDate ?? null,
              isUpdate: true,
            }
          );
          const savedRaw = await this.withValidToken((token, server) =>
            updateCipherApi(server, token, item!.id, payload)
          ).catch(() => ({ ...rawCipher, login: updatedRawLogin }));
          const nextSync: SyncResponse = {
            ...this.encryptedSync,
            ciphers: this.encryptedSync.ciphers.map((c) => (c.id === item!.id ? savedRaw : c)),
          };
          const acc = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
          if (acc) {
            await this.commitActiveAccountSnapshot({
              expectedAccountKey: this.accountProfileKey(acc.server, acc.email),
              expectedGeneration: this.accountGeneration,
              encryptedSync: nextSync,
            });
          } else {
            await this.storage.localSet(KEYS.ENCRYPTED_SYNC, nextSync);
          }
          this.encryptedSync = nextSync;
        } catch {
          // Proceed with signing using nextCounter even if background persistence fails
        }
      }
    }

    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    return signVaultPasskeyAssertion({
      credential: cred,
      rpId: cred.rpId,
      challengeB64Url: params.challengeB64Url,
      origin: pageParsed.origin,
      crossOrigin: Boolean(params.crossOrigin),
      counterOverride: nextCounter,
    });
  }

  async queryPasskeyCreateCandidates(params: {
    pageUrl: string;
    rpId: string;
    excludeCredentialIds: string[];
  }): Promise<PasskeyCreateQueryResult> {
    await this.ensureHydrated();
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    const settings = await this.getSettings();
    if (!account) {
      return {
        status: 'logged_out',
        enabled: settings.passkeyAutofill,
        alreadyExists: false,
        candidates: [],
      };
    }
    if (!this.isUnlocked()) {
      return {
        status: 'locked',
        enabled: settings.passkeyAutofill,
        alreadyExists: false,
        candidates: [],
      };
    }
    if (!settings.passkeyAutofill) {
      return {
        status: 'unlocked',
        enabled: false,
        alreadyExists: false,
        candidates: [],
      };
    }

    let pageHost = '';
    try {
      pageHost = new URL(params.pageUrl).hostname.toLowerCase();
    } catch {
      return { status: 'unlocked', enabled: true, alreadyExists: false, candidates: [] };
    }

    const effectiveRpId = (params.rpId || pageHost).trim().toLowerCase();
    if (!isValidRpIdForHost(effectiveRpId, pageHost)) {
      return { status: 'unlocked', enabled: true, alreadyExists: false, candidates: [] };
    }

    const excludeSet = new Set(params.excludeCredentialIds.filter(Boolean));
    let alreadyExists = false;

    if (excludeSet.size > 0) {
      for (const item of this.items) {
        if (item.type !== CipherType.Login || !item.login?.fido2Credentials?.length) continue;
        for (const cred of item.login.fido2Credentials) {
          if (cred.rpId.trim().toLowerCase() !== effectiveRpId) continue;
          try {
            const rawIdB64Url = uint8ArrayToBase64Url(parseBitwardenCredentialId(cred.credentialId));
            if (excludeSet.has(rawIdB64Url)) {
              alreadyExists = true;
              break;
            }
          } catch {
            // ignore malformed credentialId
          }
        }
        if (alreadyExists) break;
      }
    }

    const matchedItems = matchItemsForUrl(this.items, params.pageUrl);
    const seen = new Set<string>();
    const candidates: PasskeyCreateCandidate[] = [];

    const pushCandidate = (item: VaultItem) => {
      if (
        seen.has(item.id) ||
        item.type !== CipherType.Login ||
        item.edit === false ||
        item.deletedDate ||
        item.archivedDate
      ) {
        return;
      }
      seen.add(item.id);
      candidates.push({
        itemId: item.id,
        itemName: item.name,
        username: item.login?.username || '',
        hasPasskey: Boolean(item.login?.fido2Credentials?.length || item.login?.hasPasskey),
      });
    };

    for (const item of matchedItems) {
      pushCandidate(item);
    }

    // Also include Login items that already hold a passkey for this RP ID
    for (const item of this.items) {
      if (item.type !== CipherType.Login || !item.login?.fido2Credentials?.length) continue;
      if (item.login.fido2Credentials.some((c) => c.rpId.trim().toLowerCase() === effectiveRpId)) {
        pushCandidate(item);
      }
    }

    return {
      status: 'unlocked',
      enabled: true,
      alreadyExists,
      candidates,
    };
  }

  async createPasskeyForSite(params: {
    pageUrl: string;
    targetItemId?: string | null;
    itemName?: string;
    rpId: string;
    rpName: string;
    userIdB64Url: string;
    userName: string;
    userDisplayName: string;
    challengeB64Url: string;
    origin: string;
    crossOrigin?: boolean;
    discoverable?: boolean;
  }): Promise<CreatedPasskeyAttestation> {
    await this.ensureHydrated();
    if (!this.isUnlocked() || !this.encryptedSync) {
      throw new Error('密码库已锁定');
    }
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');

    const pageParsed = new URL(params.pageUrl);
    if (pageParsed.origin !== params.origin) {
      throw new Error('安全拦截：Passkey 创建来源与当前标签页不匹配');
    }

    const effectiveRpId = (params.rpId || pageParsed.hostname).trim().toLowerCase();
    if (!isValidRpIdForHost(effectiveRpId, pageParsed.hostname)) {
      throw new Error('安全拦截：Passkey RP ID 与当前网站域名不匹配');
    }

    const { attestation, credential } = await createVaultPasskeyCredential({
      rpId: effectiveRpId,
      rpName: params.rpName || effectiveRpId,
      userIdB64Url: params.userIdB64Url,
      userName: params.userName,
      userDisplayName: params.userDisplayName,
      challengeB64Url: params.challengeB64Url,
      origin: pageParsed.origin,
      crossOrigin: Boolean(params.crossOrigin),
      discoverable: params.discoverable !== false,
    });

    const targetId = params.targetItemId?.trim() || '';
    const expectedAccountKey = this.accountProfileKey(account.server, account.email);
    const expectedGeneration = this.accountGeneration;

    if (targetId) {
      // Attach passkey to an existing Login item
      const existingItem = this.items.find((i) => i.id === targetId);
      const rawCipher = this.encryptedSync.ciphers.find((c) => c.id === targetId);
      if (!existingItem || !rawCipher || existingItem.type !== CipherType.Login) {
        throw new Error('未找到可保存通行密钥的登录项目');
      }
      if (existingItem.edit === false) {
        throw new Error('该项目为只读权限，请选择其他项目或新建项目保存');
      }
      if (
        (rawCipher.reprompt ?? 0) > 0 &&
        !this.isItemRepromptAuthorized(expectedAccountKey, targetId, rawCipher.revisionDate ?? null)
      ) {
        throw new Error('REPROMPT_REQUIRED: 该项目已启用主密码二次确认，请先验证主密码');
      }

      if (this.v2Session && !rawCipher.organizationId && rawCipher.key && rawCipher.data) {
        const content = await this.v2Session.openCipherContent(rawCipher as unknown as V2Cipher);
        const prevList = Array.isArray(content.typeData.fido2Credentials)
          ? (content.typeData.fido2Credentials as Array<Record<string, unknown>>)
          : [];
        content.typeData = {
          ...content.typeData,
          fido2Credentials: [...prevList, credential],
        };
        const { key, data } = await this.v2Session.sealCipherContent(content, rawCipher.key);
        const userKeyId = account.userKeyId || this.v2Session.userKeyIdHex;
        const payload: Record<string, unknown> = {
          encryptedFor: this.encryptedSync.profile.id,
          encryptedByKeyId: userKeyId,
          type: rawCipher.type,
          favorite: Boolean(rawCipher.favorite),
          reprompt: rawCipher.reprompt ?? 0,
          key,
          data,
          lastKnownRevisionDate: rawCipher.revisionDate ?? null,
          folderId: rawCipher.folderId ?? null,
        };
        if (rawCipher.archivedDate) payload.archivedDate = rawCipher.archivedDate;
        await this.applyV2Write({
          method: 'PUT',
          path: `/ciphers/${encodeURIComponent(existingItem.id)}`,
          body: payload,
          targetId: existingItem.id,
          confirm: (resolvedId, _before, after) => {
            const afterCipher = (after.ciphers || []).find((c) => c.id === resolvedId);
            return Boolean(afterCipher && afterCipher.data === data && afterCipher.key === key);
          },
        });
      } else if (this.keyRing) {
        const cipherKey = await this.resolveExistingCipherKey(rawCipher);
        const encCred = await encryptFido2Credential(credential, cipherKey);
        const updatedRawLogin = {
          ...(rawCipher.login || {}),
          fido2Credentials: [...(rawCipher.login?.fido2Credentials || []), encCred],
        };
        const { id: _id, edit: _e, viewPassword: _vp, ...rest } = existingItem;
        const payload = await encryptCipherRequest(
          rest,
          this.keyRing,
          rawCipher.key,
          updatedRawLogin,
          {
            existingRaw: rawCipher,
            lastKnownRevisionDate: rawCipher.revisionDate ?? null,
            isUpdate: true,
          }
        );
        let savedRaw: RawCipher;
        if (account.isDemo) {
          savedRaw = {
            ...rawCipher,
            ...(payload as Partial<RawCipher>),
            id: existingItem.id,
            revisionDate: new Date().toISOString(),
          };
        } else {
          savedRaw = await this.withValidToken((token, server) =>
            updateCipherApi(server, token, existingItem.id, payload)
          );
        }
        const nextSync: SyncResponse = {
          ...this.encryptedSync,
          ciphers: this.encryptedSync.ciphers.map((c) => (c.id === existingItem.id ? savedRaw : c)),
        };
        await this.commitActiveAccountSnapshot({
          expectedAccountKey,
          expectedGeneration,
          encryptedSync: nextSync,
        });
        this.encryptedSync = nextSync;
        if (this.v2Session) {
          const decrypted = await this.v2Session.decryptVault(this.encryptedSync);
          this.items = decrypted.items;
          this.trashedItems = decrypted.trashedItems;
          this.folders = decrypted.folders;
          this.organizations = decrypted.organizations;
          this.collections = decrypted.collections;
          this.v2VaultSkippedCount = decrypted.skippedItemsCount;
          this.v2VaultDecryptWarnings = decrypted.decryptWarnings;
          this.syncPartialDecryptState();
        } else if (this.userKey) {
          const decrypted = await decryptSyncVault(
            this.encryptedSync,
            this.userKey,
            this.getWebVaultBase(account)
          );
          this.items = decrypted.items;
          this.trashedItems = decrypted.trashedItems;
          this.folders = decrypted.folders;
          this.organizations = decrypted.organizations;
          this.collections = decrypted.collections;
          this.keyRing = decrypted.keyRing;
        }
        this.notifyVaultStateChanged();
      } else {
        throw new Error('缺少加密密钥，无法保存通行密钥');
      }

      const settings = await this.getSettings();
      this.storage.onActivity?.(settings.autoLockMinutes);
      return attestation;
    }

    // Create a brand new personal Login item with the new Passkey
    const itemName =
      params.itemName?.trim() ||
      params.rpName?.trim() ||
      getDisplayHost(params.pageUrl) ||
      effectiveRpId;
    const itemUsername = params.userName?.trim() || params.userDisplayName?.trim() || '';

    if (this.v2Session) {
      const content: V2ContentBlob = {
        name: itemName,
        notes: null,
        typeData: {
          type: 'login',
          username: itemUsername,
          password: '',
          totp: '',
          uris: [{ uri: pageParsed.origin, match: null }],
          fido2Credentials: [credential],
        },
        fields: [],
        extra: {},
      };
      const { key, data } = await this.v2Session.sealCipherContent(content);
      const userKeyId = account.userKeyId || this.v2Session.userKeyIdHex;
      const payload: Record<string, unknown> = {
        encryptedFor: this.encryptedSync.profile.id,
        encryptedByKeyId: userKeyId,
        type: CipherType.Login,
        favorite: false,
        reprompt: 0,
        key,
        data,
        lastKnownRevisionDate: null,
        folderId: null,
      };
      await this.applyV2Write({
        method: 'POST',
        path: '/ciphers',
        body: payload,
        confirm: (resolvedId, _before, after) => {
          const afterCipher = (after.ciphers || []).find((c) => c.id === resolvedId);
          return Boolean(afterCipher && afterCipher.data === data && afterCipher.key === key);
        },
      });
    } else if (this.keyRing && this.userKey) {
      const newItem: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'> = {
        organizationId: null,
        folderId: null,
        type: CipherType.Login,
        name: itemName,
        notes: '',
        favorite: false,
        reprompt: 0,
        fields: [],
        hasCipherKey: true,
        login: {
          username: itemUsername,
          password: '',
          totp: '',
          uris: [{ uri: pageParsed.origin, match: null }],
          hasPasskey: true,
          fido2Credentials: [credential],
        },
      };
      const payload = await encryptCipherRequest(newItem, this.keyRing);
      let savedRaw: RawCipher;
      if (account.isDemo) {
        const now = new Date().toISOString();
        savedRaw = {
          ...(payload as unknown as RawCipher),
          id: `demo-passkey-${crypto.randomUUID().slice(0, 8)}`,
          creationDate: now,
          revisionDate: now,
          edit: true,
          viewPassword: true,
        };
      } else {
        savedRaw = await this.withValidToken((token, server) =>
          createCipherApi(server, token, payload)
        );
      }
      const nextSync: SyncResponse = {
        ...this.encryptedSync,
        ciphers: [...this.encryptedSync.ciphers, savedRaw],
      };
      await this.commitActiveAccountSnapshot({
        expectedAccountKey,
        expectedGeneration,
        encryptedSync: nextSync,
      });
      this.encryptedSync = nextSync;
      const decrypted = await decryptSyncVault(
        this.encryptedSync,
        this.userKey,
        this.getWebVaultBase(account)
      );
      this.items = decrypted.items;
      this.trashedItems = decrypted.trashedItems;
      this.folders = decrypted.folders;
      this.organizations = decrypted.organizations;
      this.collections = decrypted.collections;
      this.keyRing = decrypted.keyRing;
      this.notifyVaultStateChanged();
    } else {
      throw new Error('缺少加密密钥，无法保存通行密钥');
    }

    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);
    return attestation;
  }

  async saveCapturedLogin(params: {
    url: string;
    title: string;
    username: string;
    password: string;
  }): Promise<VaultStateSnapshot> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');

    const host = getDisplayHost(params.url);
    const matches = matchItemsForUrl(this.items, params.url);
    const existing = matches.find(
      (m) =>
        m.login?.username.trim().toLowerCase() === params.username.trim().toLowerCase()
    );

    if (existing && existing.login) {
      const { id, edit: _e, viewPassword: _v, ...rest } = existing;
      return this.saveItem(
        {
          ...rest,
          login: {
            ...existing.login,
            password: params.password,
          },
        },
        id
      );
    }

    return this.saveItem({
      organizationId: null,
      folderId: null,
      type: CipherType.Login,
      name: params.title?.trim() || host || '新登录账号',
      notes: '',
      favorite: false,
      reprompt: 0,
      login: {
        username: params.username,
        password: params.password,
        totp: '',
        uris: [{ uri: params.url, match: UriMatchType.Domain }],
      },
      fields: [],
    });
  }

  // --- Restricted Autofill Helpers (Always URL-scoped!) ---

  async getMatchSummariesForUrl(pageUrl: string): Promise<MatchSummaryResult> {
    await this.ensureHydrated();

    if (this.isUnlocked()) {
      const cached = this.matchSummaryCache.get(pageUrl);
      if (cached) {
        // Refresh LRU order on cache hit
        this.matchSummaryCache.delete(pageUrl);
        this.matchSummaryCache.set(pageUrl, cached);
        return this.cloneMatchSummaryResult(cached);
      }

      const inflight = this.matchSummaryInflight.get(pageUrl);
      if (inflight) {
        return this.cloneMatchSummaryResult(await inflight);
      }
    }

    const gen = this.matchSummaryCacheGeneration;
    const compute = async (): Promise<MatchSummaryResult> => {
      const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
      const settings = await this.getSettings();
      if (!account) return { status: 'logged_out', matches: [], settings };
      if (!this.isUnlocked()) return { status: 'locked', matches: [], settings };

      const accountKey = this.accountProfileKey(account.server, account.email);
      const matched = matchItemsForUrl(this.items, pageUrl).filter(
        (m) =>
          (m.reprompt ?? 0) <= 0 ||
          this.isItemRepromptAuthorized(accountKey, m.id, m.revisionDate ?? null)
      );
      const result: MatchSummaryResult = {
        status: 'unlocked',
        settings,
        matches: matched.map((m) => ({
          id: m.id,
          name: m.name,
          username: m.login?.username || '',
          domain: getDisplayHost(m.login?.uris[0]?.uri || ''),
          hasTotp: Boolean(m.login?.totp),
          favorite: m.favorite,
        })),
      };

      if (gen === this.matchSummaryCacheGeneration && this.isUnlocked()) {
        if (this.matchSummaryCache.size >= VaultEngine.MAX_MATCH_SUMMARY_CACHE_ENTRIES) {
          const oldestKey = this.matchSummaryCache.keys().next().value;
          if (oldestKey !== undefined) {
            this.matchSummaryCache.delete(oldestKey);
          }
        }
        this.matchSummaryCache.set(pageUrl, this.cloneMatchSummaryResult(result));
      }

      return result;
    };

    const promise = compute();
    if (this.isUnlocked() && gen === this.matchSummaryCacheGeneration) {
      this.matchSummaryInflight.set(pageUrl, promise);
    }

    try {
      const result = await promise;
      return this.cloneMatchSummaryResult(result);
    } finally {
      if (this.matchSummaryInflight.get(pageUrl) === promise) {
        this.matchSummaryInflight.delete(pageUrl);
      }
    }
  }

  async getFillPayloadForUrl(itemId: string, pageUrl: string, bypassUriCheck = false): Promise<FillPayload> {
    await this.ensureHydrated();
    if (!this.isUnlocked()) throw new Error('密码库已锁定');
    const account = await this.storage.localGet<AccountInfo>(KEYS.ACCOUNT);
    if (!account) throw new Error('未登录');
    const item = this.items.find((i) => i.id === itemId);
    if (!item || item.type !== CipherType.Login || !item.login) {
      throw new Error('未找到可填充的登录项');
    }
    const accountKey = this.accountProfileKey(account.server, account.email);
    if (
      (item.reprompt ?? 0) > 0 &&
      !this.isItemRepromptAuthorized(accountKey, item.id, item.revisionDate ?? null)
    ) {
      throw new Error('REPROMPT_REQUIRED: 该项目已启用主密码二次确认，请先验证主密码');
    }

    // Anti-phishing guard: content script requests MUST match sender.tab.url
    if (!bypassUriCheck) {
      const matched = item.login.uris.some((u) => isUriMatch(pageUrl, u.uri, u.match));
      if (!matched) {
        throw new Error('安全拦截：该凭据与当前页面域名不匹配');
      }
    }

    let totpCode: string | undefined;
    if (item.login.totp) {
      const res = await generateTotp(item.login.totp);
      totpCode = res?.code;
    }

    const settings = await this.getSettings();
    this.storage.onActivity?.(settings.autoLockMinutes);

    return {
      name: item.name,
      username: item.login.username,
      password: item.login.password,
      totp: totpCode,
    };
  }
}
