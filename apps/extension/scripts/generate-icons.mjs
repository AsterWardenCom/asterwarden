import fs from 'fs';
import path from 'path';
import zlib from 'zlib';

// Pure-Node PNG writer for crisp antialiased AsterWarden shield+star icons
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function encodePNG(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const raw = Buffer.alloc(height * (1 + width * 4));
  for (let y = 0; y < height; y++) {
    raw[y * (1 + width * 4)] = 0;
    rgba.copy(raw, y * (1 + width * 4) + 1, y * width * 4, (y + 1) * width * 4);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', idat), chunk('IEND', Buffer.alloc(0))]);
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

function smoothstep(edge0, edge1, x) {
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

function roundedRectSDF(x, y, bx, by, r) {
  const qx = Math.abs(x) - bx + r;
  const qy = Math.abs(y) - by + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const ss = 4; // 4x4 supersampling

  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let rAcc = 0, gAcc = 0, bAcc = 0, aAcc = 0;

      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const u = ((px + (sx + 0.5) / ss) / size) * 2 - 1;
          const v = ((py + (sy + 0.5) / ss) / size) * 2 - 1;

          // Squircle background
          const bgD = roundedRectSDF(u, v, 0.88, 0.88, 0.42);
          const bgAlpha = 1 - smoothstep(-0.02, 0.02, bgD);

          if (bgAlpha <= 0) continue;

          // Rich sapphire-cobalt gradient (1Password / AsterWarden aesthetic)
          const t = clamp((u * 0.35 + v * 0.65 + 1) * 0.5, 0, 1);
          let r = 24 * (1 - t) + 10 * t;
          let g = 132 * (1 - t) + 74 * t;
          let b = 255 * (1 - t) + 226 * t;

          // Subtle top inner sheen
          const sheen = Math.max(0, 1 - Math.hypot(u * 0.9, (v + 0.55) * 1.3)) * 0.25;
          r = clamp(r + sheen * 160, 0, 255);
          g = clamp(g + sheen * 190, 0, 255);
          b = clamp(b + sheen * 255, 0, 255);

          // Outer crisp white keyhole/ring (1Password inspired concentric dial + 4-point aster star)
          const dist = Math.hypot(u, v);
          const outerRing = 1 - smoothstep(0.0, 0.03, Math.abs(dist - 0.52) - 0.085);
          // 4-point star (Aster) inside center
          const ax = Math.abs(u);
          const ay = Math.abs(v);
          // Hyperbolic diamond star: (ax^0.65 + ay^0.65) <= 0.36^0.65
          const starMetric = Math.pow(ax, 0.68) + Math.pow(ay, 0.68);
          const starMask = 1 - smoothstep(0.37, 0.41, starMetric);

          // Inner subtle notch accents at N/S/E/W on outer ring
          const fg = clamp(Math.max(outerRing * 0.96, starMask), 0, 1);

          r = r * (1 - fg) + 255 * fg;
          g = g * (1 - fg) + 255 * fg;
          b = b * (1 - fg) + 255 * fg;

          rAcc += r * bgAlpha;
          gAcc += g * bgAlpha;
          bAcc += b * bgAlpha;
          aAcc += bgAlpha;
        }
      }

      const samples = ss * ss;
      const idx = (py * size + px) * 4;
      const a = aAcc / samples;
      if (a > 0) {
        rgba[idx] = Math.round(clamp(rAcc / aAcc, 0, 255));
        rgba[idx + 1] = Math.round(clamp(gAcc / aAcc, 0, 255));
        rgba[idx + 2] = Math.round(clamp(bAcc / aAcc, 0, 255));
        rgba[idx + 3] = Math.round(clamp(a * 255, 0, 255));
      }
    }
  }
  return encodePNG(size, size, rgba);
}

const outDir = path.resolve('public/icons');
fs.mkdirSync(outDir, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  fs.writeFileSync(path.join(outDir, `icon-${size}.png`), renderIcon(size));
}
console.log('Generated AsterWarden icons in public/icons/');
