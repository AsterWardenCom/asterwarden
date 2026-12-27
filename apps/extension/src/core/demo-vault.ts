/**
 * Real End-to-End Encrypted Demo Vault
 *
 * Uses the exact same Bitwarden AES-256-CBC + HMAC-SHA256 encryption pipeline as a real server,
 * allowing users to experience AsterWarden's 1Password-grade UI/UE safely without connecting
 * their production Bitwarden account first.
 */

import { encryptCipherRequest } from './cipher-mapper';
import {
  SymmetricCryptoKey,
  encryptBytes,
  encryptString,
  generateSymmetricKey,
  makeMasterKey,
  stretchMasterKey,
} from './crypto';
import {
  CipherType,
  FieldType,
  KdfConfig,
  KdfType,
  RawCipher,
  RawFolder,
  SyncResponse,
  UriMatchType,
  VaultItem,
} from './types';

export const DEMO_EMAIL = 'demo@asterwarden.local';
export const DEMO_MASTER_PASSWORD = 'aster-demo-password';
export const DEMO_KDF: KdfConfig = {
  kdf: KdfType.PBKDF2_SHA256,
  kdfIterations: 10000, // fast unlock for local demo only
};

export async function createEncryptedDemoVault(): Promise<{
  sync: SyncResponse;
  userKey: SymmetricCryptoKey;
  protectedUserKey: string;
}> {
  const masterKey = await makeMasterKey(DEMO_MASTER_PASSWORD, DEMO_EMAIL, DEMO_KDF);
  const stretched = await stretchMasterKey(masterKey);
  const userKey = generateSymmetricKey();
  const protectedUserKey = await encryptBytes(userKey.raw, stretched);

  const keyRing = { userKey, orgKeys: new Map<string, SymmetricCryptoKey>() };

  const rawFolders: RawFolder[] = await Promise.all(
    [
      { id: 'folder-dev', name: '开发与云服务' },
      { id: 'folder-finance', name: '金融与支付' },
      { id: 'folder-personal', name: '个人日常' },
    ].map(async (f) => ({
      id: f.id,
      name: await encryptString(f.name, userKey),
    }))
  );

  const sampleItems: Array<Omit<VaultItem, 'edit' | 'viewPassword'>> = [
    {
      id: 'demo-github',
      organizationId: null,
      folderId: 'folder-dev',
      type: CipherType.Login,
      name: 'GitHub',
      notes: '主开发账号，已开启 2FA 与 SSH 密钥签名。',
      favorite: true,
      reprompt: 0,
      login: {
        username: 'alex@example.com',
        password: 'Kr8#vQ2!mZp9$wLx4@nT',
        totp: 'JBSWY3DPEHPK3PXP',
        uris: [{ uri: 'https://github.com/login', match: UriMatchType.Domain }],
        hasPasskey: true,
      },
      fields: [
        { name: '恢复邮箱', value: 'backup@asterwarden.local', type: FieldType.Text },
        { name: 'Recovery Code', value: 'A8K2-9MPQ-4TXZ', type: FieldType.Hidden },
      ],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-cloudflare',
      organizationId: null,
      folderId: 'folder-dev',
      type: CipherType.Login,
      name: 'Cloudflare',
      notes: 'DNS 与 Workers 生产环境控制台。',
      favorite: true,
      reprompt: 0,
      login: {
        username: 'ops@asterwarden.dev',
        password: 'Velvet-Cobalt-74-Horizon',
        totp: 'MFRGGZDFMZTWQ2LK',
        uris: [{ uri: 'https://dash.cloudflare.com', match: UriMatchType.Domain }],
      },
      fields: [],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-vercel',
      organizationId: null,
      folderId: 'folder-dev',
      type: CipherType.Login,
      name: 'Vercel',
      notes: '前端部署平台。',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'alex@example.com',
        password: 'x9$Tm4#Qp2!vN8@kR5&z',
        totp: '',
        uris: [{ uri: 'https://vercel.com', match: UriMatchType.Domain }],
      },
      fields: [],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-openai',
      organizationId: null,
      folderId: 'folder-dev',
      type: CipherType.Login,
      name: 'OpenAI Platform',
      notes: 'API 控制台账号。',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'ai-lab@asterwarden.dev',
        password: 'Summer2024!', // Intentional weak/reused example for Watchtower demo
        totp: '',
        uris: [{ uri: 'https://platform.openai.com', match: UriMatchType.Domain }],
      },
      fields: [],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-legacy-forum',
      organizationId: null,
      folderId: 'folder-personal',
      type: CipherType.Login,
      name: '老旧技术论坛',
      notes: '用于演示 Watchtower 的重复密码与 HTTP 不安全链接提醒。',
      favorite: false,
      reprompt: 0,
      login: {
        username: 'dev_member',
        password: 'Summer2024!', // Intentional duplicate for Watchtower demo
        totp: '',
        uris: [{ uri: 'http://legacy-forum.example.org/login', match: UriMatchType.Domain }],
      },
      fields: [],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-card',
      organizationId: null,
      folderId: 'folder-finance',
      type: CipherType.Card,
      name: '招商银行 Visa 全币种',
      notes: '用于海外云服务账单扣款。',
      favorite: true,
      reprompt: 0,
      card: {
        cardholderName: 'ALEX CHEN',
        brand: 'Visa',
        number: '4242 4242 4242 8899',
        expMonth: '08',
        expYear: '2029',
        code: '731',
      },
      fields: [],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-identity',
      organizationId: null,
      folderId: 'folder-personal',
      type: CipherType.Identity,
      name: '个人常用地址与资料',
      notes: '用于网购与开发者表单快速填充。',
      favorite: false,
      reprompt: 0,
      identity: {
        title: 'Mr',
        firstName: 'Alex',
        middleName: '',
        lastName: 'Chen',
        company: 'Aster Studio',
        email: 'alex@example.com',
        phone: '+86 138 0013 8000',
        address1: '上海市徐汇区漕河泾开发区 88 号',
        address2: 'A 座 1208 室',
        address3: '',
        city: 'Shanghai',
        state: 'Shanghai',
        postalCode: '200233',
        country: 'China',
        ssn: '',
        username: 'alex',
        passportNumber: '',
        licenseNumber: '',
      },
      fields: [],
      revisionDate: new Date().toISOString(),
    },
    {
      id: 'demo-note',
      organizationId: null,
      folderId: 'folder-dev',
      type: CipherType.SecureNote,
      name: '生产服务器 SSH 应急恢复指南',
      notes:
        'Bastion IP: 10.24.0.12\n端口: 2222\nYubiKey 备用公钥已存放在硬件保险箱。\n每次轮换密钥后记得同步到 Bitwarden。',
      favorite: false,
      reprompt: 0,
      fields: [],
      revisionDate: new Date().toISOString(),
    },
  ];

  const rawCiphers: RawCipher[] = [];
  for (const item of sampleItems) {
    const req = await encryptCipherRequest(item, keyRing);
    rawCiphers.push({
      ...(req as unknown as RawCipher),
      id: item.id,
      revisionDate: item.revisionDate,
      creationDate: item.revisionDate,
      deletedDate: null,
      edit: true,
      viewPassword: true,
    });
  }

  const sync: SyncResponse = {
    profile: {
      id: 'demo-user-001',
      name: 'Aster Demo',
      email: DEMO_EMAIL,
      emailVerified: true,
      premium: true,
      key: protectedUserKey,
      privateKey: null,
      organizations: [],
    },
    folders: rawFolders,
    ciphers: rawCiphers,
  };

  return { sync, userKey, protectedUserKey };
}
