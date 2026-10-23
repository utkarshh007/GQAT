// Draws the Netras Spider icon (a stylised red spider on white) at 16/32/48/128 px and writes PNGs to icons/.
// A tiny anti-aliased rasteriser (4×4 supersampling) and a hand-written PNG encoder: no dependencies.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateSync } from "node:zlib";

const RED = [0xe1, 0x06, 0x00];
const out = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");
mkdirSync(out, { recursive: true });

// Shapes in a unit square (0..1).
const legs = [
  // left side: from body outwards, bent at the knee
  [[0.44, 0.47], [0.25, 0.30], [0.16, 0.12]],
  [[0.42, 0.53], [0.20, 0.44], [0.07, 0.38]],
  [[0.42, 0.60], [0.20, 0.64], [0.08, 0.76]],
  [[0.44, 0.67], [0.27, 0.80], [0.20, 0.94]],
];
const allLegs = [...legs, ...legs.map((l) => l.map(([x, y]) => [1 - x, y]))];

function segDist(px, py, ax, ay, bx, by) {
  const dx = bx - ax, dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

function shape(x, y, size) {
  const legW = size <= 16 ? 0.085 : size <= 32 ? 0.065 : 0.05;
  // abdomen
  if (((x - 0.5) / 0.17) ** 2 + ((y - 0.64) / 0.2) ** 2 <= 1) return "red";
  // head
  if (Math.hypot(x - 0.5, y - 0.38) <= 0.105) return "red";
  // thread from the top
  if (size >= 32 && Math.abs(x - 0.5) <= legW / 2.5 && y >= 0.04 && y <= 0.3) return "red";
  for (const l of allLegs) for (let i = 0; i < l.length - 1; i++) if (segDist(x, y, l[i][0], l[i][1], l[i + 1][0], l[i + 1][1]) <= legW / 2) return "red";
  // white mark on the abdomen (Netras "N"-like notch) for larger sizes
  return null;
}

function inRoundedSquare(x, y) {
  const r = 0.2, m = 0.0;
  const cx = Math.min(Math.max(x, m + r), 1 - m - r), cy = Math.min(Math.max(y, m + r), 1 - m - r);
  return Math.hypot(x - cx, y - cy) <= r;
}

function render(size) {
  const px = Buffer.alloc(size * size * 4);
  const ss = 4;
  for (let j = 0; j < size; j++) {
    for (let i = 0; i < size; i++) {
      let red = 0, bg = 0;
      for (let sj = 0; sj < ss; sj++) for (let si = 0; si < ss; si++) {
        const x = (i + (si + 0.5) / ss) / size, y = (j + (sj + 0.5) / ss) / size;
        if (!inRoundedSquare(x, y)) continue;
        bg++;
        if (shape(x, y, size) === "red") red++;
      }
      const n = ss * ss, a = bg / n, rf = bg ? red / bg : 0;
      const o = (j * size + i) * 4;
      px[o] = Math.round(255 * (1 - rf) + RED[0] * rf);
      px[o + 1] = Math.round(255 * (1 - rf) + RED[1] * rf);
      px[o + 2] = Math.round(255 * (1 - rf) + RED[2] * rf);
      px[o + 3] = Math.round(255 * a);
    }
  }
  return png(size, size, px);
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td) >>> 0);
  return Buffer.concat([len, td, crc]);
}

function png(w, h, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const raw = Buffer.alloc((w * 4 + 1) * h);
  for (let y = 0; y < h; y++) {
    raw[y * (w * 4 + 1)] = 0;
    rgba.copy(raw, y * (w * 4 + 1) + 1, y * w * 4, (y + 1) * w * 4);
  }
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}

for (const size of [16, 32, 48, 128]) {
  writeFileSync(join(out, `icon-${size}.png`), render(size));
  console.log(`icons/icon-${size}.png`);
}
