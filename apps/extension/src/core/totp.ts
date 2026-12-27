/**
 * Local RFC 6238 TOTP Generator (Web Crypto API)
 * Supports standard Base32 secrets, otpauth://totp/... URIs, SHA-1/SHA-256/SHA-512,
 * custom digits/period, and steam:// tokens.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_CHARS = '23456789BCDFGHJKMNPQRTVWXY';

export interface ParsedTotp {
  secret: Uint8Array;
  digits: number;
  period: number;
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-512';
  isSteam: boolean;
}

export interface TotpResult {
  code: string;
  formatted: string;
  period: number;
  remainingSeconds: number;
  progress: number; // 0..1 remaining
}

export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

export function parseTotpUri(raw: string): ParsedTotp | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let secretStr = trimmed;
  let digits = 6;
  let period = 30;
  let algorithm: 'SHA-1' | 'SHA-256' | 'SHA-512' = 'SHA-1';
  let isSteam = false;

  if (trimmed.toLowerCase().startsWith('steam://')) {
    isSteam = true;
    secretStr = trimmed.slice('steam://'.length);
    digits = 5;
  } else if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const url = new URL(trimmed);
      const s = url.searchParams.get('secret');
      if (!s) return null;
      secretStr = s;
      const d = Number(url.searchParams.get('digits'));
      if (d >= 5 && d <= 8) digits = d;
      const p = Number(url.searchParams.get('period'));
      if (p >= 5 && p <= 300) period = p;
      const alg = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase();
      if (alg === 'SHA256' || alg === 'SHA-256') algorithm = 'SHA-256';
      else if (alg === 'SHA512' || alg === 'SHA-512') algorithm = 'SHA-512';
      else algorithm = 'SHA-1';
      if (url.searchParams.get('encoder')?.toLowerCase() === 'steam') {
        isSteam = true;
        digits = 5;
      }
    } catch {
      return null;
    }
  }

  const secret = decodeBase32(secretStr);
  if (secret.length === 0) return null;
  return { secret, digits, period, algorithm, isSteam };
}

export async function generateTotp(
  rawSecretOrUri: string,
  nowMs = Date.now()
): Promise<TotpResult | null> {
  const parsed = parseTotpUri(rawSecretOrUri);
  if (!parsed) return null;

  const epochSec = Math.floor(nowMs / 1000);
  const counter = Math.floor(epochSec / parsed.period);
  const remainingSeconds = parsed.period - (epochSec % parsed.period);
  const progress = remainingSeconds / parsed.period;

  // 8-byte big-endian counter
  const counterBytes = new Uint8Array(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = Number(c & 0xffn);
    c >>= 8n;
  }

  const key = await crypto.subtle.importKey(
    'raw',
    parsed.secret.buffer.slice(
      parsed.secret.byteOffset,
      parsed.secret.byteOffset + parsed.secret.byteLength
    ) as ArrayBuffer,
    { name: 'HMAC', hash: parsed.algorithm },
    false,
    ['sign']
  );

  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  let code: string;
  if (parsed.isSteam) {
    let val = binary;
    let out = '';
    for (let i = 0; i < 5; i++) {
      out += STEAM_CHARS[val % STEAM_CHARS.length];
      val = Math.floor(val / STEAM_CHARS.length);
    }
    code = out;
  } else {
    const mod = 10 ** parsed.digits;
    code = (binary % mod).toString().padStart(parsed.digits, '0');
  }

  const formatted =
    code.length === 6
      ? `${code.slice(0, 3)} ${code.slice(3)}`
      : code.length === 8
        ? `${code.slice(0, 4)} ${code.slice(4)}`
        : code;

  return {
    code,
    formatted,
    period: parsed.period,
    remainingSeconds,
    progress,
  };
}
