/**
 * Bitwarden Sync/Cipher/Folder Zero-Knowledge Encryption & Decryption Mapper
 * Handles personal UserKey, Organization RSA-unwrapped keys, and Per-Cipher Keys.
 */

import {
  SymmetricCryptoKey,
  decryptToBytes,
  decryptToBytesAuthenticated,
  decryptToString,
  encryptBytes,
  encryptString,
  generateSymmetricKey,
  makeSymmetricKeyFromBytes,
  rsaDecrypt,
} from './crypto';
import { decryptSend } from './send-crypto';
import {
  CipherType,
  DecryptedAttachment,
  DecryptedCard,
  DecryptedFido2CredentialView,
  DecryptedField,
  DecryptedIdentity,
  DecryptedLogin,
  DecryptedPasswordHistory,
  DecryptedSshKey,
  RawCipher,
  RawFido2Credential,
  RawFolder,
  RawOrganization,
  SyncResponse,
  VaultCollection,
  VaultFolder,
  VaultItem,
  VaultOrganization,
  VaultSend,
} from './types';

export interface KeyRing {
  userKey: SymmetricCryptoKey | null;
  orgKeys: Map<string, SymmetricCryptoKey>;
}

/**
 * Build a complete KeyRing from the decrypted UserKey + SyncResponse profile (unwrapping org keys via RSA private key).
 */
export async function buildKeyRing(
  userKey: SymmetricCryptoKey,
  sync: SyncResponse
): Promise<KeyRing> {
  const orgKeys = new Map<string, SymmetricCryptoKey>();

  if (sync.profile.privateKey && sync.profile.organizations?.length) {
    try {
      const privateKeyPkcs8 = await decryptToBytesAuthenticated(sync.profile.privateKey, userKey);
      for (const org of sync.profile.organizations as RawOrganization[]) {
        if (!org.key || !org.enabled) continue;
        try {
          const rawOrgKey = await rsaDecrypt(org.key, privateKeyPkcs8);
          orgKeys.set(org.id, makeSymmetricKeyFromBytes(rawOrgKey));
        } catch {
          // Skip orgs whose key cannot be decrypted without breaking personal vault
        }
      }
      privateKeyPkcs8.fill(0);
    } catch {
      // Ignore RSA private key errors so personal items still decrypt cleanly
    }
  }

  return { userKey, orgKeys };
}

async function resolveCipherKey(
  raw: RawCipher,
  keyRing: KeyRing
): Promise<SymmetricCryptoKey | null> {
  const baseKey = raw.organizationId
    ? keyRing.orgKeys.get(raw.organizationId) ?? null
    : keyRing.userKey;

  if (!baseKey) return null;

  // Bitwarden supports per-cipher encryption keys (`cipher.key`)
  if (raw.key) {
    const rawCipherKey = await decryptToBytes(raw.key, baseKey);
    return makeSymmetricKeyFromBytes(rawCipherKey);
  }
  return baseKey;
}

export async function decryptFolder(
  raw: RawFolder,
  userKey: SymmetricCryptoKey
): Promise<VaultFolder> {
  return {
    id: raw.id,
    name: await decryptToString(raw.name, userKey),
  };
}

export async function decryptCipher(
  raw: RawCipher,
  keyRing: KeyRing
): Promise<VaultItem | null> {
  const key = await resolveCipherKey(raw, keyRing);
  if (!key) return null;

  const dec = (val?: string | null) => decryptToString(val, key);

  const fields: DecryptedField[] = [];
  if (raw.fields?.length) {
    for (const f of raw.fields) {
      fields.push({
        name: await dec(f.name),
        value: await dec(f.value),
        type: f.type,
        linkedId: f.linkedId ?? null,
      });
    }
  }

  let login: DecryptedLogin | undefined;
  if (raw.type === CipherType.Login && raw.login) {
    const uris = [];
    if (raw.login.uris?.length) {
      for (const u of raw.login.uris) {
        const decryptedUri = await dec(u.uri);
        if (decryptedUri) {
          uris.push({ uri: decryptedUri, match: u.match ?? null });
        }
      }
    }
    const fido2Credentials: DecryptedFido2CredentialView[] = [];
    if (raw.login.fido2Credentials?.length) {
      for (const cred of raw.login.fido2Credentials) {
        try {
          const credentialId = await dec(cred.credentialId);
          const keyValue = await dec(cred.keyValue);
          const rpId = await dec(cred.rpId);
          if (!credentialId || !keyValue || !rpId) continue;
          fido2Credentials.push({
            credentialId,
            keyType: (await dec(cred.keyType)) || 'public-key',
            keyAlgorithm: (await dec(cred.keyAlgorithm)) || 'ECDSA',
            keyCurve: (await dec(cred.keyCurve)) || 'P-256',
            keyValue,
            rpId,
            userHandle: await dec(cred.userHandle),
            userName: await dec(cred.userName),
            counter: (await dec(cred.counter)) || '0',
            rpName: await dec(cred.rpName),
            userDisplayName: await dec(cred.userDisplayName),
            discoverable: (await dec(cred.discoverable)) || 'true',
            creationDate: cred.creationDate || '',
          });
        } catch {
          // Skip malformed passkey entry without breaking login decryption
        }
      }
    }

    login = {
      username: await dec(raw.login.username),
      password: await dec(raw.login.password),
      totp: await dec(raw.login.totp),
      uris,
      passwordRevisionDate: raw.login.passwordRevisionDate ?? null,
      hasPasskey: fido2Credentials.length > 0 || Boolean(raw.login.fido2Credentials?.length),
      fido2Credentials,
    };
  }

  let card: DecryptedCard | undefined;
  if (raw.type === CipherType.Card && raw.card) {
    card = {
      cardholderName: await dec(raw.card.cardholderName),
      brand: await dec(raw.card.brand),
      number: await dec(raw.card.number),
      expMonth: await dec(raw.card.expMonth),
      expYear: await dec(raw.card.expYear),
      code: await dec(raw.card.code),
    };
  }

  let identity: DecryptedIdentity | undefined;
  if (raw.type === CipherType.Identity && raw.identity) {
    identity = {
      title: await dec(raw.identity.title),
      firstName: await dec(raw.identity.firstName),
      middleName: await dec(raw.identity.middleName),
      lastName: await dec(raw.identity.lastName),
      address1: await dec(raw.identity.address1),
      address2: await dec(raw.identity.address2),
      address3: await dec(raw.identity.address3),
      city: await dec(raw.identity.city),
      state: await dec(raw.identity.state),
      postalCode: await dec(raw.identity.postalCode),
      country: await dec(raw.identity.country),
      company: await dec(raw.identity.company),
      email: await dec(raw.identity.email),
      phone: await dec(raw.identity.phone),
      ssn: await dec(raw.identity.ssn),
      username: await dec(raw.identity.username),
      passportNumber: await dec(raw.identity.passportNumber),
      licenseNumber: await dec(raw.identity.licenseNumber),
    };
  }

  let sshKey: DecryptedSshKey | undefined;
  if (raw.type === CipherType.SshKey && raw.sshKey) {
    sshKey = {
      privateKey: await dec(raw.sshKey.privateKey),
      publicKey: await dec(raw.sshKey.publicKey),
      keyFingerprint: await dec(raw.sshKey.keyFingerprint),
    };
  }

  const attachments: DecryptedAttachment[] = [];
  if (raw.attachments?.length) {
    for (const att of raw.attachments) {
      attachments.push({
        id: att.id,
        fileName: (await dec(att.fileName)) || 'attachment.bin',
        sizeName: att.sizeName || (att.size ? `${att.size} B` : ''),
        sizeBytes: typeof att.size === 'number' ? att.size : Number(att.size) || null,
        hasKey: Boolean(att.key),
      });
    }
  }

  const passwordHistory: DecryptedPasswordHistory[] = [];
  if (raw.passwordHistory?.length) {
    for (const h of raw.passwordHistory) {
      const p = await dec(h.password);
      if (p) {
        passwordHistory.push({
          password: p,
          lastUsedDate: h.lastUsedDate || '',
        });
      }
    }
  }

  return {
    id: raw.id,
    organizationId: raw.organizationId ?? null,
    folderId: raw.folderId ?? null,
    collectionIds: raw.collectionIds || [],
    type: raw.type,
    name: await dec(raw.name),
    notes: await dec(raw.notes),
    favorite: Boolean(raw.favorite),
    reprompt: raw.reprompt ?? 0,
    login,
    card,
    identity,
    sshKey,
    fields,
    passwordHistory,
    attachments,
    revisionDate: raw.revisionDate,
    creationDate: raw.creationDate,
    deletedDate: raw.deletedDate ?? null,
    archivedDate: raw.archivedDate ?? null,
    edit: raw.edit !== false,
    viewPassword: raw.viewPassword !== false,
    hasCipherKey: Boolean(raw.key),
  };
}

export async function decryptSyncVault(
  sync: SyncResponse,
  userKey: SymmetricCryptoKey,
  webVaultBase = 'https://vault.bitwarden.com'
): Promise<{
  items: VaultItem[];
  trashedItems: VaultItem[];
  folders: VaultFolder[];
  organizations: VaultOrganization[];
  collections: VaultCollection[];
  sends: VaultSend[];
  keyRing: KeyRing;
}> {
  const keyRing = await buildKeyRing(userKey, sync);

  const folders: VaultFolder[] = [];
  for (const rf of sync.folders || []) {
    try {
      folders.push(await decryptFolder(rf, userKey));
    } catch {
      folders.push({ id: rf.id, name: '[无法解密的文件夹]' });
    }
  }
  folders.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));

  const items: VaultItem[] = [];
  const trashedItems: VaultItem[] = [];
  for (const rc of sync.ciphers || []) {
    try {
      const dec = await decryptCipher(rc, keyRing);
      if (!dec) continue;
      if (rc.deletedDate) trashedItems.push(dec);
      else items.push(dec);
    } catch {
      // Skip corrupted cipher rather than failing the entire vault
    }
  }

  items.sort((a, b) => {
    if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
    return a.name.localeCompare(b.name, 'zh-CN');
  });
  trashedItems.sort((a, b) => (b.deletedDate || '').localeCompare(a.deletedDate || ''));

  const sends: VaultSend[] = [];
  for (const rs of sync.sends || []) {
    try {
      sends.push(await decryptSend(rs, userKey, webVaultBase));
    } catch {
      // Skip undecryptable send
    }
  }
  sends.sort((a, b) => (b.deletionDate || '').localeCompare(a.deletionDate || ''));

  const organizations: VaultOrganization[] = [];
  for (const org of (sync.profile.organizations || []) as RawOrganization[]) {
    if (org.enabled && keyRing.orgKeys.has(org.id)) {
      organizations.push({ id: org.id, name: org.name });
    }
  }
  organizations.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));

  const collections: VaultCollection[] = [];
  for (const col of sync.collections || []) {
    const orgKey = keyRing.orgKeys.get(col.organizationId);
    if (!orgKey) continue;
    try {
      const name = (await decryptToString(col.name, orgKey)) || col.name;
      collections.push({ id: col.id, organizationId: col.organizationId, name });
    } catch {
      collections.push({ id: col.id, organizationId: col.organizationId, name: col.name });
    }
  }
  collections.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));

  return { items, trashedItems, folders, organizations, collections, sends, keyRing };
}

/**
 * Encrypt a single Bitwarden FIDO2 / Passkey credential with a cipher's symmetric key.
 */
export async function encryptFido2Credential(
  cred: DecryptedFido2CredentialView,
  cipherKey: SymmetricCryptoKey
): Promise<RawFido2Credential> {
  const encOpt = async (val?: string | null): Promise<string | null> => {
    if (!val) return null;
    return encryptString(val, cipherKey);
  };
  return {
    credentialId: await encryptString(cred.credentialId, cipherKey),
    keyType: await encryptString(cred.keyType || 'public-key', cipherKey),
    keyAlgorithm: await encryptString(cred.keyAlgorithm || 'ECDSA', cipherKey),
    keyCurve: await encryptString(cred.keyCurve || 'P-256', cipherKey),
    keyValue: await encryptString(cred.keyValue, cipherKey),
    rpId: await encryptString(cred.rpId, cipherKey),
    userHandle: await encOpt(cred.userHandle),
    userName: await encOpt(cred.userName),
    counter: await encryptString(cred.counter || '0', cipherKey),
    rpName: await encOpt(cred.rpName),
    userDisplayName: await encOpt(cred.userDisplayName),
    discoverable: await encryptString(cred.discoverable || 'true', cipherKey),
    creationDate: cred.creationDate || new Date().toISOString(),
  };
}

export interface EncryptCipherRequestOptions {
  existingRaw?: RawCipher | null;
  lastKnownRevisionDate?: string | null;
  isUpdate?: boolean;
}

/**
 * Encrypt a VaultItem into Bitwarden's official CipherRequest DTO format.
 * Preserves per-cipher key, fido2Credentials, passwordHistory, passwordRevisionDate,
 * and includes `lastKnownRevisionDate` on updates.
 */
export async function encryptCipherRequest(
  item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>,
  keyRing: KeyRing,
  existingRawKey?: string | null,
  existingRawFido2?: RawCipher['login'],
  options?: EncryptCipherRequestOptions
): Promise<Record<string, unknown>> {
  const existingRaw = options?.existingRaw ?? null;
  const effectiveRawKey = existingRawKey ?? existingRaw?.key ?? null;
  const effectiveRawLogin = existingRawFido2 ?? existingRaw?.login ?? null;
  const effectiveOrgId = existingRaw ? (existingRaw.organizationId ?? item.organizationId ?? null) : (item.organizationId ?? null);

  const baseKey = effectiveOrgId
    ? keyRing.orgKeys.get(effectiveOrgId) ?? null
    : keyRing.userKey;
  if (!baseKey) {
    throw new Error(
      effectiveOrgId
        ? '未找到目标组织的加密密钥'
        : '缺少 V1 用户主密钥，无法加密个人项目'
    );
  }

  let cipherKey = baseKey;
  let encryptedCipherKey: string | null = null;

  if (effectiveRawKey) {
    const rawKeyBytes = await decryptToBytes(effectiveRawKey, baseKey);
    cipherKey = makeSymmetricKeyFromBytes(rawKeyBytes);
    encryptedCipherKey = effectiveRawKey;
  } else if (item.hasCipherKey) {
    const freshKey = generateSymmetricKey();
    cipherKey = freshKey;
    encryptedCipherKey = await encryptBytes(freshKey.raw, baseKey);
  }

  const encOpt = async (val?: string | null): Promise<string | null> => {
    if (!val) return null;
    return encryptString(val, cipherKey);
  };

  // Preserve existing encrypted passwordHistory directly from verified existingRaw
  // without relying on plaintext passwordHistory from the edit form (D02).
  let passwordHistoryEntries: Array<{ password: string; lastUsedDate: string }> = [];
  if (existingRaw) {
    if (Array.isArray(existingRaw.passwordHistory)) {
      for (const h of existingRaw.passwordHistory) {
        if (typeof h?.password === 'string' && h.password && typeof h?.lastUsedDate === 'string' && h.lastUsedDate) {
          passwordHistoryEntries.push({
            password: h.password,
            lastUsedDate: h.lastUsedDate,
          });
        }
      }
    }
  } else if (Array.isArray(item.passwordHistory) && item.passwordHistory.length > 0) {
    for (const h of item.passwordHistory.filter((entry) => Boolean(entry.password)).slice(0, 5)) {
      passwordHistoryEntries.push({
        password: await encryptString(h.password, cipherKey),
        lastUsedDate: h.lastUsedDate?.trim() || new Date().toISOString(),
      });
    }
  }

  let passwordRevisionDate: string | null =
    effectiveRawLogin?.passwordRevisionDate ?? item.login?.passwordRevisionDate ?? null;

  if (item.type === CipherType.Login && item.login && existingRaw) {
    const oldEncPwd = existingRaw.login?.password ?? null;
    if (oldEncPwd) {
      let oldPlain = '';
      try {
        oldPlain = await decryptToString(oldEncPwd, cipherKey);
      } catch {
        oldPlain = '';
      }
      if (oldPlain && oldPlain !== item.login.password) {
        const nowIso = new Date().toISOString();
        const archivedEnc = await encryptString(oldPlain, cipherKey);
        // Deduplicate by plaintext password while preserving newest-first order and max 5 entries
        const deduped: Array<{ password: string; lastUsedDate: string }> = [
          { password: archivedEnc, lastUsedDate: nowIso },
        ];
        for (const entry of passwordHistoryEntries) {
          if (deduped.length >= 5) break;
          let entryPlain: string | null = null;
          try {
            entryPlain = await decryptToString(entry.password, cipherKey);
          } catch {
            entryPlain = null;
          }
          if (entryPlain !== null && entryPlain === oldPlain) {
            continue;
          }
          deduped.push(entry);
        }
        passwordHistoryEntries = deduped.slice(0, 5);
        passwordRevisionDate = nowIso;
      }
    } else if (item.login.password) {
      passwordRevisionDate = new Date().toISOString();
    }
  }

  const payload: Record<string, unknown> = {
    type: item.type,
    organizationId: effectiveOrgId,
    folderId: item.folderId ?? null,
    name: await encryptString(item.name || '未命名项目', cipherKey),
    notes: await encOpt(item.notes),
    favorite: Boolean(item.favorite),
    archivedDate: item.archivedDate ?? existingRaw?.archivedDate ?? null,
    reprompt: item.reprompt ?? 0,
    key: encryptedCipherKey,
    fields: await Promise.all(
      (item.fields || []).map(async (f) => ({
        name: await encOpt(f.name),
        value: await encOpt(f.value),
        type: f.type,
        linkedId: f.linkedId ?? null,
      }))
    ),
    passwordHistory: passwordHistoryEntries.length > 0 ? passwordHistoryEntries : null,
  };

  const effectiveLastKnownRevision =
    options?.lastKnownRevisionDate ??
    (options?.isUpdate ? (item.revisionDate ?? existingRaw?.revisionDate ?? null) : null);
  if (effectiveLastKnownRevision) {
    payload.lastKnownRevisionDate = effectiveLastKnownRevision;
  }

  if (item.type === CipherType.Login && item.login) {
    payload.login = {
      username: await encOpt(item.login.username),
      password: await encOpt(item.login.password),
      passwordRevisionDate,
      totp: await encOpt(item.login.totp),
      uris: await Promise.all(
        (item.login.uris || [])
          .filter((u) => u.uri.trim().length > 0)
          .map(async (u) => ({
            uri: await encryptString(u.uri.trim(), cipherKey),
            match: u.match ?? null,
          }))
      ),
      ...(effectiveRawLogin?.fido2Credentials?.length
        ? { fido2Credentials: effectiveRawLogin.fido2Credentials }
        : item.login.fido2Credentials?.length
          ? {
              fido2Credentials: await Promise.all(
                item.login.fido2Credentials.map((c) => encryptFido2Credential(c, cipherKey))
              ),
            }
          : {}),
    };
  } else if (item.type === CipherType.SecureNote) {
    payload.secureNote = { type: 0 };
  } else if (item.type === CipherType.Card && item.card) {
    payload.card = {
      cardholderName: await encOpt(item.card.cardholderName),
      brand: await encOpt(item.card.brand),
      number: await encOpt(item.card.number),
      expMonth: await encOpt(item.card.expMonth),
      expYear: await encOpt(item.card.expYear),
      code: await encOpt(item.card.code),
    };
  } else if (item.type === CipherType.Identity && item.identity) {
    payload.identity = {
      title: await encOpt(item.identity.title),
      firstName: await encOpt(item.identity.firstName),
      middleName: await encOpt(item.identity.middleName),
      lastName: await encOpt(item.identity.lastName),
      address1: await encOpt(item.identity.address1),
      address2: await encOpt(item.identity.address2),
      address3: await encOpt(item.identity.address3),
      city: await encOpt(item.identity.city),
      state: await encOpt(item.identity.state),
      postalCode: await encOpt(item.identity.postalCode),
      country: await encOpt(item.identity.country),
      company: await encOpt(item.identity.company),
      email: await encOpt(item.identity.email),
      phone: await encOpt(item.identity.phone),
      ssn: await encOpt(item.identity.ssn),
      username: await encOpt(item.identity.username),
      passportNumber: await encOpt(item.identity.passportNumber),
      licenseNumber: await encOpt(item.identity.licenseNumber),
    };
  } else if (item.type === CipherType.SshKey && item.sshKey) {
    payload.sshKey = {
      privateKey: await encOpt(item.sshKey.privateKey),
      publicKey: await encOpt(item.sshKey.publicKey),
      keyFingerprint: await encOpt(item.sshKey.keyFingerprint),
    };
  }

  return payload;
}
