import { describe, expect, it } from 'vitest';
import {
  deriveCryptoWalletFromMnemonic,
  generateCryptoWallet,
} from '../src/core/crypto-wallet';
import {
  formatDatabaseUri,
  formatServerSshCommand,
  formatWifiQrPayload,
  parseRecoveryCodes,
  resolveTemplateId,
  serializeRecoveryCodes,
} from '@asterwarden/shared';

const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

describe('Crypto Wallet Generator (BIP-39 / BIP-32 / BIP-84 / SLIP-0010)', () => {
  it('matches official EVM BIP-44 + EIP-55 test vector', () => {
    const w = deriveCryptoWalletFromMnemonic('evm', TEST_MNEMONIC, '');
    expect(w.address).toBe('0x9858EfFD232B4033E47d90003D41EC34EcaEda94');
    expect(w.privateKey).toBe(
      '0x1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727',
    );
    expect(w.derivationPath).toBe("m/44'/60'/0'/0/0");
  });

  it('matches official Bitcoin BIP-84 Native SegWit + WIF test vector', () => {
    const w = deriveCryptoWalletFromMnemonic('bitcoin', TEST_MNEMONIC, '');
    expect(w.address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
    expect(w.privateKey).toBe('KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d');
    expect(w.derivationPath).toBe("m/84'/0'/0'/0/0");
  });

  it('matches official Solana SLIP-0010 Ed25519 test vector', () => {
    const w = deriveCryptoWalletFromMnemonic('solana', TEST_MNEMONIC, '');
    expect(w.address).toBe('HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk');
    expect(w.derivationPath).toBe("m/44'/501'/0'/0'");
  });

  it('generates valid random 12 and 24 word wallets for all chains', () => {
    const evm = generateCryptoWallet('evm', 12);
    expect(evm.mnemonic.split(' ')).toHaveLength(12);
    expect(evm.address).toMatch(/^0x[0-9a-fA-F]{40}$/);

    const sol = generateCryptoWallet('solana', 24);
    expect(sol.mnemonic.split(' ')).toHaveLength(24);
    expect(sol.address.length).toBeGreaterThanOrEqual(32);

    const btc = generateCryptoWallet('bitcoin', 12);
    expect(btc.address.startsWith('bc1q')).toBe(true);
  });
});

describe('Smart Templates Helpers', () => {
  it('resolves template marker and formats DB URI, SSH, Wi-Fi QR, Recovery Codes', () => {
    const dbItem = {
      name: 'Prod DB',
      fields: [
        { name: 'aw:template', value: 'database', hidden: false },
        { name: 'Engine', value: 'PostgreSQL', hidden: false },
        { name: 'Host', value: 'db.acme.dev', hidden: false },
        { name: 'Port', value: '5432', hidden: false },
        { name: 'Database', value: 'prod', hidden: false },
        { name: 'Username', value: 'admin', hidden: false },
        { name: 'Password', value: 'p@ss', hidden: true },
      ],
    };
    expect(resolveTemplateId(dbItem)).toBe('database');
    expect(formatDatabaseUri(dbItem.fields)).toBe(
      'postgres://admin:p%40ss@db.acme.dev:5432/prod',
    );
    expect(
      formatServerSshCommand([
        { name: 'Hostname / IP', value: '10.0.0.5' },
        { name: 'Username', value: 'deploy' },
        { name: 'SSH Port', value: '2222' },
      ]),
    ).toBe('ssh -p 2222 deploy@10.0.0.5');
    expect(
      formatWifiQrPayload([
        { name: 'SSID', value: 'Office-5G' },
        { name: 'Security', value: 'WPA3' },
        { name: 'Wi-Fi Password', value: 'secret123' },
      ]),
    ).toBe('WIFI:T:WPA;S:Office-5G;P:secret123;;');

    const parsed = parseRecoveryCodes('AAAA-1111\n[x] BBBB-2222');
    expect(parsed).toEqual([
      { code: 'AAAA-1111', used: false },
      { code: 'BBBB-2222', used: true },
    ]);
    expect(serializeRecoveryCodes(parsed)).toBe('AAAA-1111\n[x] BBBB-2222');
  });
});
