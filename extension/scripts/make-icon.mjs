// Generates images/icon.png (128x128, a magnifier on a blue square) with no dependencies. Run once: node scripts/make-icon.mjs
import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";

const N = 128;
const px = Buffer.alloc(N * N * 4);
const set = (x, y, r, g, b) => { const i = (y * N + x) * 4; px[i] = r; px[i + 1] = g; px[i + 2] = b; px[i + 3] = 255; };
for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) {
  set(x, y, 0, 94, 160);
  const d = Math.hypot(x - 56, y - 56);
  if (d > 28 && d < 40) set(x, y, 255, 255, 255);                       // lens ring
  const t = (x - 82 + (y - 82)) / Math.SQRT2, s = (x - 82 - (y - 82)) / Math.SQRT2; // handle, 45 degrees
  if (x > 78 && y > 78 && x < 112 && y < 112 && Math.abs(s) < 6 && t > -4 && t < 36) set(x, y, 255, 255, 255);
}
const raw = Buffer.alloc((N * 4 + 1) * N);
for (let y = 0; y < N; y++) { raw[y * (N * 4 + 1)] = 0; px.copy(raw, y * (N * 4 + 1) + 1, y * N * 4, (y + 1) * N * 4); }
const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const chunk = (type, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const td = Buffer.concat([Buffer.from(type), data]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([len, td, c]); };
const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(N, 0); ihdr.writeUInt32BE(N, 4); ihdr[8] = 8; ihdr[9] = 6;
mkdirSync(new URL("../images/", import.meta.url), { recursive: true });
writeFileSync(new URL("../images/icon.png", import.meta.url), Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]));
