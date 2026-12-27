/**
 * 1Password-Style Cryptographically Secure Password / Passphrase / PIN Generator
 * Uses crypto.getRandomValues with rejection sampling (zero modulo bias).
 */

export type GeneratorMode = 'password' | 'passphrase' | 'pin';
export type UsernameMode = 'plus' | 'catchall' | 'word' | 'simplelogin' | 'anonaddy' | 'duckduckgo' | 'fastmail';

export interface PasswordOptions {
  mode: GeneratorMode;
  // Password mode
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  minNumbers?: number;
  minSymbols?: number;
  avoidAmbiguous: boolean;
  // Passphrase mode
  wordCount: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
  // PIN mode
  pinLength: number;
}

export const DEFAULT_GENERATOR_OPTIONS: PasswordOptions = {
  mode: 'password',
  length: 14,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: false,
  minNumbers: 1,
  minSymbols: 1,
  avoidAmbiguous: false,
  wordCount: 4,
  separator: '-',
  capitalize: false,
  includeNumber: false,
  pinLength: 6,
};

export interface StrengthInfo {
  score: 0 | 1 | 2 | 3 | 4; // 0=Very Weak, 1=Weak, 2=Fair, 3=Strong, 4=Excellent
  entropyBits: number;
  label: string;
  crackTime: string;
  color: string;
}

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*';
const AMBIGUOUS = /[Il1O0]/g;

// Curated EFF-inspired memorable wordlist (high clarity, zero confusing spellings)
const WORDLIST = [
  'acorn', 'alpine', 'amber', 'anchor', 'apricot', 'arcade', 'arctic', 'arrow', 'aspen', 'aster',
  'atlas', 'aurora', 'autumn', 'bamboo', 'banjo', 'banyan', 'basalt', 'beacon', 'birch', 'bison',
  'blossom', 'boulder', 'breeze', 'bridge', 'brook', 'cactus', 'canyon', 'caramel', 'cascade', 'cedar',
  'celeste', 'chalice', 'cinder', 'citrus', 'clover', 'cobalt', 'comet', 'compass', 'condor', 'copper',
  'coral', 'cosmos', 'crater', 'crimson', 'crystal', 'cypress', 'dagger', 'dahlia', 'delta', 'dolphin',
  'dragon', 'drizzle', 'dune', 'eclipse', 'elder', 'ember', 'emerald', 'equinox', 'falcon', 'fennel',
  'ferret', 'fjord', 'flint', 'forest', 'fossil', 'fountain', 'garnet', 'gazelle', 'geyser', 'ginger',
  'glacier', 'granite', 'griffin', 'harbor', 'harvest', 'hazel', 'helium', 'heron', 'horizon', 'indigo',
  'island', 'ivory', 'jaguar', 'jasper', 'juniper', 'kestrel', 'kindle', 'kingdom', 'lagoon', 'lantern',
  'laurel', 'lemon', 'leopard', 'lilac', 'linden', 'lotus', 'lunar', 'lynx', 'magnet', 'mango',
  'maple', 'marble', 'meadow', 'mercury', 'meteor', 'mirage', 'monarch', 'monsoon', 'mosaic', 'mulberry',
  'nebula', 'nectar', 'nickel', 'nimbus', 'nomad', 'nutmeg', 'oasis', 'obsidian', 'ocean', 'olive',
  'onyx', 'opal', 'oracle', 'orchard', 'orchid', 'oriole', 'osprey', 'otter', 'palace', 'panther',
  'papaya', 'paradox', 'pebble', 'pelican', 'pepper', 'peridot', 'phoenix', 'pilgrim', 'pine', 'planet',
  'plaza', 'plum', 'polar', 'poplar', 'prairie', 'prism', 'pulse', 'puma', 'quartz', 'quiver',
  'radiant', 'raindrop', 'raven', 'redwood', 'reef', 'rhythm', 'ribbon', 'ridge', 'river', 'robin',
  'rocket', 'ruby', 'saffron', 'sailing', 'salmon', 'sapphire', 'saturn', 'scarlet', 'sequoia', 'shadow',
  'sherbet', 'sierra', 'silver', 'skyline', 'slate', 'solstice', 'sonnet', 'sparrow', 'spectra', 'spruce',
  'starlight', 'stellar', 'summit', 'sunrise', 'sunset', 'sycamore', 'tangerine', 'tempest', 'thistle', 'thunder',
  'timber', 'topaz', 'tornado', 'trident', 'tundra', 'tulip', 'turbine', 'twilight', 'umbrella', 'unicorn',
  'valley', 'velvet', 'venture', 'verbena', 'vertex', 'vesper', 'violet', 'voyager', 'walnut', 'whisper',
  'willow', 'winter', 'wisteria', 'wizard', 'yarrow', 'zenith', 'zephyr', 'zircon',
];

function secureRandomInt(max: number): number {
  if (max <= 1) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % max;
    }
  }
}

function shuffle<T>(arr: T[]): T[] {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export function generateSecret(options: PasswordOptions): string {
  if (options.mode === 'pin') {
    const len = Math.max(4, Math.min(16, options.pinLength || 6));
    let out = '';
    for (let i = 0; i < len; i++) {
      out += DIGITS[secureRandomInt(DIGITS.length)];
    }
    return out;
  }

  if (options.mode === 'passphrase') {
    const count = Math.max(3, Math.min(20, options.wordCount || 4));
    const words: string[] = [];
    for (let i = 0; i < count; i++) {
      let w = WORDLIST[secureRandomInt(WORDLIST.length)];
      if (options.capitalize) {
        w = w.charAt(0).toUpperCase() + w.slice(1);
      }
      words.push(w);
    }
    if (options.includeNumber) {
      const idx = secureRandomInt(words.length);
      words[idx] += String(secureRandomInt(10));
    }
    return words.join(options.separator ?? '-');
  }

  // Random Password mode (unified standard: minNumbers, minSymbols, avoidAmbiguous)
  const filter = (s: string) => (options.avoidAmbiguous ? s.replace(AMBIGUOUS, '') : s);
  const upperPool = options.uppercase ? filter(UPPER) : '';
  const lowerPool = options.lowercase ? filter(LOWER) : '';
  const numPool = options.numbers ? filter(DIGITS) : '';
  const symPool = options.symbols ? SYMBOLS : '';

  const pools: string[] = [upperPool, lowerPool, numPool, symPool].filter((p) => p.length > 0);
  if (pools.length === 0) {
    pools.push(filter(LOWER), filter(DIGITS));
  }

  const allChars = pools.join('');
  const length = Math.max(5, Math.min(128, options.length || 14));
  const chars: string[] = [];

  if (upperPool && chars.length < length) {
    chars.push(upperPool[secureRandomInt(upperPool.length)]);
  }
  if (lowerPool && chars.length < length) {
    chars.push(lowerPool[secureRandomInt(lowerPool.length)]);
  }
  if (numPool) {
    const wantNums = Math.max(1, Math.min(9, options.minNumbers ?? 1));
    for (let i = 0; i < wantNums && chars.length < length; i++) {
      chars.push(numPool[secureRandomInt(numPool.length)]);
    }
  }
  if (symPool) {
    const wantSyms = Math.max(1, Math.min(9, options.minSymbols ?? 1));
    for (let i = 0; i < wantSyms && chars.length < length; i++) {
      chars.push(symPool[secureRandomInt(symPool.length)]);
    }
  }

  while (chars.length < length) {
    chars.push(allChars[secureRandomInt(allChars.length)]);
  }

  return shuffle(chars).join('');
}

function randomAlnum(len: number): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < len; i++) out += chars[secureRandomInt(chars.length)];
  return out;
}

export function generateLocalUsername(opts: {
  mode: 'plus' | 'catchall' | 'word';
  baseEmail?: string;
  catchallDomain?: string;
  capitalize?: boolean;
  includeNumber?: boolean;
}): { ok: true; value: string } | { ok: false; error: string } {
  if (opts.mode === 'plus') {
    const email = (opts.baseEmail || '').trim();
    const at = email.indexOf('@');
    if (at <= 0 || at === email.length - 1) {
      return { ok: false, error: '请输入有效的电子邮箱（例如 you@gmail.com）' };
    }
    return { ok: true, value: `${email.slice(0, at)}+${randomAlnum(8)}@${email.slice(at + 1)}` };
  }
  if (opts.mode === 'catchall') {
    const domain = (opts.catchallDomain || '').trim().replace(/^@/, '');
    if (!domain.includes('.')) {
      return { ok: false, error: '请输入有效的域名（例如 example.com）' };
    }
    return { ok: true, value: `${WORDLIST[secureRandomInt(WORDLIST.length)]}.${randomAlnum(4)}@${domain}` };
  }
  let word = WORDLIST[secureRandomInt(WORDLIST.length)];
  if (opts.capitalize) word = word.charAt(0).toUpperCase() + word.slice(1);
  if (opts.includeNumber) word += String(secureRandomInt(9000) + 1000);
  return { ok: true, value: word };
}

const COMMON_WEAK_PATTERNS = [
  /^123456/,
  /^password/i,
  /^qwerty/i,
  /^admin/i,
  /^letmein/i,
  /^welcome/i,
  /^iloveyou/i,
  /^abc123/i,
  /^(\w)\1{3,}$/,
];

export function evaluatePasswordStrength(password: string): StrengthInfo {
  if (!password) {
    return { score: 0, entropyBits: 0, label: '空密码', crackTime: '瞬间', color: '#EF4444' };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  const uniqueChars = new Set(password).size;
  let entropy = password.length * Math.log2(Math.max(poolSize, 2));

  // Penalize repetition and common patterns
  const diversityRatio = uniqueChars / password.length;
  if (diversityRatio < 0.6) entropy *= diversityRatio + 0.3;
  if (COMMON_WEAK_PATTERNS.some((p) => p.test(password))) {
    entropy = Math.min(entropy, 22);
  }
  if (/^\d+$/.test(password) && password.length <= 8) {
    entropy = Math.min(entropy, 26);
  }

  const bits = Math.round(entropy);

  if (bits < 36) {
    return { score: 0, entropyBits: bits, label: '极弱', crackTime: '数秒内', color: '#EF4444' };
  }
  if (bits < 52) {
    return { score: 1, entropyBits: bits, label: '较弱', crackTime: '数小时', color: '#F97316' };
  }
  if (bits < 70) {
    return { score: 2, entropyBits: bits, label: '中等', crackTime: '数月', color: '#EAB308' };
  }
  if (bits < 95) {
    return { score: 3, entropyBits: bits, label: '强', crackTime: '数百年', color: '#10B981' };
  }
  return { score: 4, entropyBits: bits, label: '极强', crackTime: '数百万年+', color: '#0A66FF' };
}
