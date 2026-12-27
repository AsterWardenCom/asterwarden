/**
 * Standards-Compliant Cryptocurrency Wallet Generator (EVM / Solana / Bitcoin)
 *
 * Bit-for-bit identical derivation to `crates/core/src/wallet.rs`:
 * - EVM (Ethereum / L2s): BIP-39 -> BIP-32 `m/44'/60'/0'/0/0` -> Keccak-256 EIP-55 address
 * - Solana (SOL):         BIP-39 -> SLIP-0010 Ed25519 `m/44'/501'/0'/0'` -> Base58 address + 64-byte keypair
 * - Bitcoin (BTC SegWit): BIP-39 -> BIP-84 `m/84'/0'/0'/0/0` -> Bech32 `bc1q...` + compressed WIF private key
 */

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha256.js';
import { sha512 } from '@noble/hashes/sha512.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ripemd160 } from '@noble/hashes/ripemd160.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { base58, bech32 } from '@scure/base';

export type WalletChain = 'evm' | 'solana' | 'bitcoin';

export interface GeneratedCryptoWallet {
  chain: WalletChain;
  network: string;
  address: string;
  publicKey: string;
  privateKey: string;
  mnemonic: string;
  derivationPath: string;
}

const HARDENED = 0x80000000;
const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

function bytesToBigInt(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < b.length; i++) {
    v = (v << 8n) | BigInt(b[i]);
  }
  return v;
}

function bigIntToBytes32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function deriveSecp256k1Path(seed: Uint8Array, path: number[]): Uint8Array {
  let I = hmac(sha512, utf8ToBytes('Bitcoin seed'), seed);
  let key: Uint8Array = new Uint8Array(I.slice(0, 32));
  let chainCode: Uint8Array = new Uint8Array(I.slice(32, 64));

  for (const index of path) {
    let data: Uint8Array;
    if ((index & HARDENED) !== 0) {
      data = concatBytes(new Uint8Array([0]), key, u32be(index));
    } else {
      const pub = secp256k1.getPublicKey(key, true);
      data = concatBytes(pub, u32be(index));
    }
    const next = hmac(sha512, chainCode, data);
    const il = bytesToBigInt(next.slice(0, 32));
    const k = bytesToBigInt(key);
    const child = (il + k) % SECP256K1_N;
    if (child === 0n) throw new Error('Derived zero secp256k1 scalar');
    key = bigIntToBytes32(child);
    chainCode = new Uint8Array(next.slice(32, 64));
  }
  return key;
}

function deriveSlip10Ed25519Path(seed: Uint8Array, path: number[]): Uint8Array {
  let I = hmac(sha512, utf8ToBytes('ed25519 seed'), seed);
  let key: Uint8Array = new Uint8Array(I.slice(0, 32));
  let chainCode: Uint8Array = new Uint8Array(I.slice(32, 64));

  for (const index of path) {
    const data = concatBytes(new Uint8Array([0]), key, u32be((index | HARDENED) >>> 0));
    const next = hmac(sha512, chainCode, data);
    key = new Uint8Array(next.slice(0, 32));
    chainCode = new Uint8Array(next.slice(32, 64));
  }
  return key;
}

function toEip55Address(addr20: Uint8Array): string {
  const lower = bytesToHex(addr20);
  const hash = bytesToHex(keccak_256(utf8ToBytes(lower)));
  let out = '0x';
  for (let i = 0; i < lower.length; i++) {
    const ch = lower[i];
    out += ch >= 'a' && ch <= 'f' && parseInt(hash[i], 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

function base58CheckEncode(payload: Uint8Array): string {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  return base58.encode(concatBytes(payload, checksum));
}

export function deriveCryptoWalletFromMnemonic(
  chain: WalletChain,
  mnemonicPhrase: string,
  passphrase = '',
): GeneratedCryptoWallet {
  const normalized = mnemonicPhrase.trim().replace(/\s+/g, ' ');
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('Invalid BIP-39 mnemonic phrase');
  }
  const seed = mnemonicToSeedSync(normalized, passphrase);

  if (chain === 'evm') {
    const priv = deriveSecp256k1Path(seed, [44 | HARDENED, 60 | HARDENED, 0 | HARDENED, 0, 0]);
    const uncompressed = secp256k1.getPublicKey(priv, false);
    const compressed = secp256k1.getPublicKey(priv, true);
    const hash = keccak_256(uncompressed.slice(1));
    return {
      chain: 'evm',
      network: 'EVM (Ethereum / L2)',
      address: toEip55Address(hash.slice(12)),
      publicKey: `0x${bytesToHex(compressed)}`,
      privateKey: `0x${bytesToHex(priv)}`,
      mnemonic: normalized,
      derivationPath: "m/44'/60'/0'/0/0",
    };
  }

  if (chain === 'solana') {
    const secret = deriveSlip10Ed25519Path(seed, [44, 501, 0, 0]);
    const pub = ed25519.getPublicKey(secret);
    const address = base58.encode(pub);
    const keypair64 = concatBytes(secret, pub);
    return {
      chain: 'solana',
      network: 'Solana',
      address,
      publicKey: address,
      privateKey: base58.encode(keypair64),
      mnemonic: normalized,
      derivationPath: "m/44'/501'/0'/0'",
    };
  }

  // Bitcoin BIP-84 Native SegWit (bc1q...)
  const priv = deriveSecp256k1Path(seed, [84 | HARDENED, 0 | HARDENED, 0 | HARDENED, 0, 0]);
  const compressed = secp256k1.getPublicKey(priv, true);
  const hash160 = ripemd160(sha256(compressed));
  const words = [0, ...bech32.toWords(hash160)];
  const address = bech32.encode('bc', words);
  const wifPayload = concatBytes(new Uint8Array([0x80]), priv, new Uint8Array([0x01]));
  return {
    chain: 'bitcoin',
    network: 'Bitcoin (Native SegWit)',
    address,
    publicKey: bytesToHex(compressed),
    privateKey: base58CheckEncode(wifPayload),
    mnemonic: normalized,
    derivationPath: "m/84'/0'/0'/0/0",
  };
}

export function generateCryptoWallet(
  chain: WalletChain,
  wordCount: 12 | 24 = 12,
  passphrase = '',
): GeneratedCryptoWallet {
  const strength = wordCount === 24 ? 256 : 128;
  const mnemonic = generateMnemonic(wordlist, strength);
  return deriveCryptoWalletFromMnemonic(chain, mnemonic, passphrase);
}
