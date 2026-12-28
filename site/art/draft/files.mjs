// The pictures of the draft: node site/art/draft/files.mjs, after `make.mjs shots pc` and `make.mjs depth pc` in art/film/.
//
// It writes img/. The first screen and, until `make.mjs shots phone` has made them, the tall pictures are those of the page.
import fs from 'node:fs';
import sharp from 'sharp';
import { readJson, reel, still, work } from '../lib/paths.mjs';

const out = (name) => new URL(`img/${name}`, import.meta.url).pathname, shots = readJson(new URL('../film/shots.json', import.meta.url).pathname), five = (time) => String(Math.round(time * 100)).padStart(5, '0');
fs.mkdirSync(out(''), { recursive: true });
fs.copyFileSync(still('see-pc-midnight-4608.avif'), out('pc-see.avif'));
fs.copyFileSync(still('see-phone-midnight-1206.avif'), out('phone-see.avif'));
const isOlder = (file, than) => !fs.existsSync(file) || fs.statSync(file).mtimeMs < fs.statSync(than).mtimeMs;

/** How near each point is, from 0 to 255. What is near takes some pixels around it with it. */
async function near(from, to, [width, height]) {
  const half = new Uint16Array(fs.readFileSync(from).buffer.slice(0)), value = (h) => { const e = (h >> 10) & 31, m = h & 1023; return e ? 2 ** (e - 15) * (1 + m / 1024) : 2 ** -14 * (m / 1024); };
  const all = Float32Array.from(half, value), sorted = all.slice().sort(), low = sorted[Math.floor(all.length * 0.02)], high = sorted[Math.floor(all.length * 0.985)];
  const share = all.map((n) => 255 * Math.min(1, Math.max(0, (n - low) / (high - low)))), bytes = Buffer.alloc(all.length), clamp = (x, most) => Math.min(most, Math.max(0, x));
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      let most = 0;
      for (let v = -2; v <= 2; v++) for (let u = -2; u <= 2; u++) most = Math.max(most, share[clamp(y + v, height - 1) * width + clamp(x + u, width - 1)]);
      bytes[(height - 1 - y) * width + x] = Math.round(most);
    }
  }
  const { data, info } = await sharp(bytes, { raw: { width, height, channels: 1 } }).blur(1.8).resize(width * 0.75, height * 0.75).raw().toBuffer({ resolveWithObject: true });
  await sharp(data, { raw: { width: info.width, height: info.height, channels: info.channels } }).toColourspace('b-w').webp({ quality: 86 }).toFile(to);
}

for (const [form, size] of [['pc', [640, 320]], ['phone', [320, 640]]]) {
  for (const { name, state, camera } of shots) {
    const picture = work(`film/${form}-shots/${form}-${name}.png`), rest = reel(`rests/${form}-${five(state)}.avif`), to = out(`${form}-${name}.avif`), depth = work(`film/${form}-depth/${form}-${five(camera)}.z`);
    if (fs.existsSync(picture)) {
      if (isOlder(to, picture)) await sharp(picture).avif({ quality: 60, effort: 5, chromaSubsampling: '4:4:4' }).toFile(to);
    } else if (!fs.existsSync(to) && fs.existsSync(rest)) fs.copyFileSync(rest, to);
    if (fs.existsSync(depth) && isOlder(out(`${form}-${name}.depth.webp`), depth)) await near(depth, out(`${form}-${name}.depth.webp`), size);
    if (!fs.existsSync(to)) console.log(`${form}-${name} is missing`);
  }
}
const files = fs.readdirSync(out('')).filter((name) => /\.(avif|webp)$/.test(name));
console.log(`${files.length} files, ${(files.reduce((sum, name) => sum + fs.statSync(out(name)).size, 0) / 1e6).toFixed(1)} MB`);
