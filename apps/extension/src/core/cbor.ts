/**
 * Compact RFC 8949 CBOR Encoder & Decoder (Zero-Dependency, MIT)
 * Supports integer-keyed maps (required by COSE headers & COSE_Key),
 * string-keyed maps, tags, byte strings, arrays, booleans, null, and floats.
 */

export class CborTag {
  constructor(
    public readonly tag: number,
    public readonly value: CborValue,
  ) {}
}

export type CborKey = number | string;
export type CborValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | CborTag
  | CborValue[]
  | Map<CborKey, CborValue>
  | { [key: string]: CborValue | undefined };

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true });

class BufWriter {
  private buf = new Uint8Array(256);
  private len = 0;

  private grow(extra: number): void {
    if (this.len + extra <= this.buf.length) return;
    let nextLen = this.buf.length * 2;
    while (nextLen < this.len + extra) nextLen *= 2;
    const next = new Uint8Array(nextLen);
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
  }

  pushByte(b: number): void {
    this.grow(1);
    this.buf[this.len++] = b & 0xff;
  }

  pushBytes(bytes: Uint8Array): void {
    this.grow(bytes.length);
    this.buf.set(bytes, this.len);
    this.len += bytes.length;
  }

  writeHeader(major: number, n: number | bigint): void {
    const hi = (major & 7) << 5;
    if (typeof n === 'bigint') {
      if (n < 0n) throw new Error('CBOR header length must be non-negative');
      if (n < 24n) {
        this.pushByte(hi | Number(n));
      } else if (n <= 0xffn) {
        this.pushByte(hi | 24);
        this.pushByte(Number(n));
      } else if (n <= 0xffffn) {
        this.pushByte(hi | 25);
        const v = Number(n);
        this.pushByte(v >>> 8);
        this.pushByte(v);
      } else if (n <= 0xffffffffn) {
        this.pushByte(hi | 26);
        const v = Number(n);
        this.pushByte(v >>> 24);
        this.pushByte(v >>> 16);
        this.pushByte(v >>> 8);
        this.pushByte(v);
      } else {
        this.pushByte(hi | 27);
        const view = new DataView(new ArrayBuffer(8));
        view.setBigUint64(0, n, false);
        this.pushBytes(new Uint8Array(view.buffer));
      }
      return;
    }
    if (n < 24) {
      this.pushByte(hi | n);
    } else if (n <= 0xff) {
      this.pushByte(hi | 24);
      this.pushByte(n);
    } else if (n <= 0xffff) {
      this.pushByte(hi | 25);
      this.pushByte(n >>> 8);
      this.pushByte(n);
    } else if (n <= 0xffffffff) {
      this.pushByte(hi | 26);
      this.pushByte(n >>> 24);
      this.pushByte(n >>> 16);
      this.pushByte(n >>> 8);
      this.pushByte(n);
    } else {
      this.writeHeader(major, BigInt(n));
    }
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

function encodeInto(w: BufWriter, val: CborValue | undefined): void {
  if (val === null || val === undefined) {
    w.pushByte(0xf6); // null
    return;
  }
  if (typeof val === 'boolean') {
    w.pushByte(val ? 0xf5 : 0xf4);
    return;
  }
  if (typeof val === 'bigint') {
    if (val >= 0n) {
      w.writeHeader(0, val);
    } else {
      w.writeHeader(1, -1n - val);
    }
    return;
  }
  if (typeof val === 'number') {
    if (Number.isInteger(val) && Number.isSafeInteger(val)) {
      if (val >= 0) {
        w.writeHeader(0, val);
      } else {
        w.writeHeader(1, -1 - val);
      }
    } else {
      w.pushByte(0xfb); // float64
      const dv = new DataView(new ArrayBuffer(8));
      dv.setFloat64(0, val, false);
      w.pushBytes(new Uint8Array(dv.buffer));
    }
    return;
  }
  if (typeof val === 'string') {
    const bytes = utf8Enc.encode(val);
    w.writeHeader(3, bytes.length);
    w.pushBytes(bytes);
    return;
  }
  if (val instanceof Uint8Array) {
    w.writeHeader(2, val.length);
    w.pushBytes(val);
    return;
  }
  if (val instanceof CborTag) {
    w.writeHeader(6, val.tag);
    encodeInto(w, val.value);
    return;
  }
  if (Array.isArray(val)) {
    w.writeHeader(4, val.length);
    for (const item of val) encodeInto(w, item);
    return;
  }
  if (val instanceof Map) {
    w.writeHeader(5, val.size);
    for (const [k, v] of val.entries()) {
      encodeInto(w, k);
      encodeInto(w, v);
    }
    return;
  }
  if (typeof val === 'object') {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined);
    w.writeHeader(5, entries.length);
    for (const [k, v] of entries) {
      encodeInto(w, k);
      encodeInto(w, v as CborValue);
    }
    return;
  }
  throw new Error(`Unsupported CBOR value type: ${typeof val}`);
}

export function cborEncode(val: CborValue): Uint8Array {
  const w = new BufWriter();
  encodeInto(w, val);
  return w.finish();
}

function decodeFloat16(bits: number): number {
  const exp = (bits >>> 10) & 0x1f;
  const mant = bits & 0x3ff;
  let val: number;
  if (exp === 0) val = mant * Math.pow(2, -24);
  else if (exp !== 31) val = (mant + 1024) * Math.pow(2, exp - 25);
  else val = mant === 0 ? Infinity : NaN;
  return bits & 0x8000 ? -val : val;
}

class BufReader {
  private view: DataView;
  pos = 0;

  constructor(private readonly data: Uint8Array) {
    this.view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  }

  remaining(): number {
    return this.data.length - this.pos;
  }

  readByte(): number {
    if (this.pos >= this.data.length) throw new Error('Unexpected end of CBOR input');
    return this.data[this.pos++];
  }

  readBytes(len: number): Uint8Array {
    if (len < 0 || this.pos + len > this.data.length) {
      throw new Error('Unexpected end of CBOR byte string');
    }
    const out = this.data.slice(this.pos, this.pos + len);
    this.pos += len;
    return out;
  }

  readArg(ai: number): number {
    if (ai < 24) return ai;
    if (ai === 24) return this.readByte();
    if (ai === 25) {
      if (this.pos + 2 > this.data.length) throw new Error('Truncated CBOR uint16');
      const v = this.view.getUint16(this.pos, false);
      this.pos += 2;
      return v;
    }
    if (ai === 26) {
      if (this.pos + 4 > this.data.length) throw new Error('Truncated CBOR uint32');
      const v = this.view.getUint32(this.pos, false);
      this.pos += 4;
      return v;
    }
    if (ai === 27) {
      if (this.pos + 8 > this.data.length) throw new Error('Truncated CBOR uint64');
      const big = this.view.getBigUint64(this.pos, false);
      this.pos += 8;
      if (big <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(big);
      throw new Error('CBOR uint64 exceeds safe integer');
    }
    throw new Error(`Invalid CBOR additional info: ${ai}`);
  }

  readValue(depth = 0): CborValue {
    if (depth > 64) throw new Error('CBOR nesting too deep');
    const ib = this.readByte();
    const major = ib >>> 5;
    const ai = ib & 0x1f;

    switch (major) {
      case 0:
        return this.readArg(ai);
      case 1:
        return -1 - this.readArg(ai);
      case 2: {
        if (ai === 31) {
          const chunks: Uint8Array[] = [];
          let total = 0;
          while (this.data[this.pos] !== 0xff) {
            const part = this.readValue(depth + 1);
            if (!(part instanceof Uint8Array)) throw new Error('Invalid indefinite bstr chunk');
            chunks.push(part);
            total += part.length;
          }
          this.pos++;
          const merged = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            merged.set(c, off);
            off += c.length;
          }
          return merged;
        }
        return this.readBytes(this.readArg(ai));
      }
      case 3: {
        if (ai === 31) {
          let out = '';
          while (this.data[this.pos] !== 0xff) {
            const part = this.readValue(depth + 1);
            if (typeof part !== 'string') throw new Error('Invalid indefinite tstr chunk');
            out += part;
          }
          this.pos++;
          return out;
        }
        return utf8Dec.decode(this.readBytes(this.readArg(ai)));
      }
      case 4: {
        const arr: CborValue[] = [];
        if (ai === 31) {
          while (this.data[this.pos] !== 0xff) arr.push(this.readValue(depth + 1));
          this.pos++;
        } else {
          const len = this.readArg(ai);
          for (let i = 0; i < len; i++) arr.push(this.readValue(depth + 1));
        }
        return arr;
      }
      case 5: {
        const map = new Map<CborKey, CborValue>();
        if (ai === 31) {
          while (this.data[this.pos] !== 0xff) {
            const k = this.readValue(depth + 1);
            const v = this.readValue(depth + 1);
            if (typeof k !== 'number' && typeof k !== 'string') {
              throw new Error('Unsupported CBOR map key type');
            }
            if (map.has(k)) {
              throw new Error(`Duplicate CBOR map key: ${String(k)}`);
            }
            map.set(k, v);
          }
          this.pos++;
        } else {
          const len = this.readArg(ai);
          for (let i = 0; i < len; i++) {
            const k = this.readValue(depth + 1);
            const v = this.readValue(depth + 1);
            if (typeof k !== 'number' && typeof k !== 'string') {
              throw new Error('Unsupported CBOR map key type');
            }
            if (map.has(k)) {
              throw new Error(`Duplicate CBOR map key: ${String(k)}`);
            }
            map.set(k, v);
          }
        }
        return map;
      }
      case 6: {
        const tag = this.readArg(ai);
        return new CborTag(tag, this.readValue(depth + 1));
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22 || ai === 23) return null;
        if (ai === 25) {
          const bits = this.readArg(25);
          return decodeFloat16(bits);
        }
        if (ai === 26) {
          if (this.pos + 4 > this.data.length) throw new Error('Truncated CBOR float32');
          const v = this.view.getFloat32(this.pos, false);
          this.pos += 4;
          return v;
        }
        if (ai === 27) {
          if (this.pos + 8 > this.data.length) throw new Error('Truncated CBOR float64');
          const v = this.view.getFloat64(this.pos, false);
          this.pos += 8;
          return v;
        }
        throw new Error(`Unsupported CBOR simple value: ${ai}`);
      }
      default:
        throw new Error(`Invalid CBOR major type: ${major}`);
    }
  }
}

export function cborDecode(bytes: Uint8Array): CborValue {
  const r = new BufReader(bytes);
  const val = r.readValue();
  if (r.remaining() !== 0) {
    throw new Error(`Trailing CBOR bytes: ${r.remaining()}`);
  }
  return val;
}

const FORBIDDEN_CBOR_PLAIN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** Convert decoded CBOR Maps with string keys into plain JS objects (preserving Uint8Array). */
export function cborToPlain(val: CborValue): unknown {
  if (val instanceof CborTag) return cborToPlain(val.value);
  if (val instanceof Uint8Array) return val;
  if (Array.isArray(val)) return val.map(cborToPlain);
  if (val instanceof Map) {
    const obj: Record<string, unknown> = {};
    for (const [k, v] of val.entries()) {
      const key = String(k);
      if (FORBIDDEN_CBOR_PLAIN_KEYS.has(key)) {
        throw new Error(`Forbidden CBOR object key: ${key}`);
      }
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new Error(`Duplicate CBOR object key after stringification: ${key}`);
      }
      Object.defineProperty(obj, key, {
        value: cborToPlain(v),
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    return obj;
  }
  return val;
}
