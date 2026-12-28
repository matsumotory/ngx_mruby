// The way around the engine, frame by frame, made from the pictures of make.mjs and the maps of motion.py:
//
//   node art/between/frames.mjs make FORM FROM TO [PART/OF]    frames 1/60 s apart, from one second of PLAY (plan.js) to another
//   node art/between/frames.mjs check FORM STEP OUT.jpg        how far a frame is from a real picture, with every STEP-th picture only
//
// In WORK_DIR/film (../lib/paths.mjs): FORM/ has the pictures, FORM-motion/ the maps between them, FORM-motion-STEP/ those
// between every STEP-th of them, and FORM-frames/ gets the frames. Several PARTs can run at the same time.
import fs from 'node:fs';
import http from 'node:http';
import { chromium } from 'playwright';
import sharp from 'sharp';
import { play } from '../../src/home-page/film/plan.js';
import { readJson, work } from '../lib/paths.mjs';

const [what, form, ...rest] = process.argv.slice(2), step = what === 'check' ? Number(rest[0]) : 1, FPS = 60, EDGE = 2;
const five = (time) => String(Math.round(time * 100)).padStart(5, '0'), picture = (time) => work(`film/${form}/${form}-${five(time)}.png`), map = (time) => work(`film/${form}-motion${step > 1 ? `-${step}` : ''}/${form}-${five(time)}.npz`);
const VALUE = Float32Array.from({ length: 65536 }, (_, h) => { const e = (h >> 10) & 31, m = h & 1023; return (h >> 15 ? -1 : 1) * (e ? 2 ** (e - 15) * (1 + m / 1024) : 2 ** -14 * (m / 1024)); });

/** The arrays of a file of numpy.savez, which are not compressed */
function arrays(file) {
  const b = fs.readFileSync(file), out = {};
  for (let at = 0; b.readUInt32LE(at) === 0x04034b50;) {
    const n = b.readUInt16LE(at + 26), extra = at + 30 + n, from = extra + b.readUInt16LE(at + 28), name = b.toString('utf8', at + 30, extra);
    const short = b.readUInt32LE(at + 18), size = short === 0xffffffff ? Number(b.readBigUInt64LE(extra + 12)) : short, body = b.subarray(from, from + size), head = 10 + body.readUInt16LE(8);
    out[name.replace('.npy', '')] = { shape: /\(([^)]*)\)/.exec(body.toString('latin1', 10, head))[1].split(',').map(Number).filter(Boolean), data: new Uint16Array(body.buffer.slice(body.byteOffset + head, body.byteOffset + size)) };
    at = from + size;
  }
  return out;
}
/** A map as a texture: right, down, near. The edge of a part also covers some points around it, which then go with it. */
function texture(time, side) {
  const all = arrays(map(time)), way = all[side].data, near = all.near.data, [h, w] = all.near.shape, out = new Uint16Array(w * h * 4), ring = [];
  for (let v = -EDGE; v <= EDGE; v++) for (let u = -EDGE; u <= EDGE; u++) if ((u || v) && u * u + v * v <= EDGE * EDGE + 1) ring.push([u, v]);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const i = y * w + x;
      let best = i; // Numbers of 16 bits above 0 are in the same order as the numbers that they stand for.
      for (const [u, v] of ring) if (x + u >= 0 && x + u < w && y + v >= 0 && y + v < h && near[(y + v) * w + x + u] > near[best]) best = (y + v) * w + x + u;
      if (VALUE[near[best]] <= VALUE[near[i]] * 1.02) best = i;
      out.set([way[best * 2], way[best * 2 + 1], near[best]], i * 4);
    }
  }
  return { w, h, out };
}
const server = http.createServer((request, response) => {
  const [, kind, time, side] = request.url.split('/');
  if (kind === 'between.js') return response.writeHead(200, { 'content-type': 'text/javascript' }).end(fs.readFileSync(new URL('between.js', import.meta.url)));
  if (kind === 'picture') return response.writeHead(200, { 'content-type': 'image/png' }).end(fs.readFileSync(picture(Number(time))));
  if (kind === 'map') { const { w, h, out } = texture(Number(time), side); return response.writeHead(200, { 'x-size': `${w},${h}` }).end(Buffer.from(out.buffer)); }
  return response.writeHead(200, { 'content-type': 'text/html' }).end('<!DOCTYPE html><canvas></canvas>');
});
await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
const times = readJson(work(`film/times-${form}.json`)).filter((time, i) => i % step === 0 && fs.existsSync(picture(time)) && fs.existsSync(map(time)));
const { width, height } = await sharp(picture(times[0])).metadata();
const browser = await chromium.launch({ args: process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'] }), page = await browser.newPage();
await page.goto(`http://127.0.0.1:${server.address().port}/`);
await page.evaluate(async ([w, h]) => {
  const { createBetween } = await import('/between.js'), canvas = Object.assign(document.querySelector('canvas'), { width: w, height: h });
  const gl = canvas.getContext('webgl2', { alpha: false, antialias: false, preserveDrawingBuffer: true, powerPreference: 'high-performance' }), way = createBetween(gl), kept = new Map();
  const load = (name, make) => kept.get(name) ?? kept.set(name, make()).get(name);
  const pictureOf = (time) => load(`picture/${time}`, async () => way.picture(await createImageBitmap(await (await fetch(`/picture/${time}`)).blob(), { colorSpaceConversion: 'none' })));
  const mapOf = (time, side) => load(`map/${time}/${side}`, async () => { const answer = await fetch(`/map/${time}/${side}`); return way.motion(new Uint16Array(await answer.arrayBuffer()), ...answer.headers.get('x-size').split(',').map(Number)); });
  window.frame = async (a, b, k) => {
    way.draw(...await Promise.all([pictureOf(a), pictureOf(b), mapOf(a, 'next'), mapOf(b, 'prev')]), k);
    const blob = await new Promise((resolve) => { canvas.toBlob(resolve, 'image/png'); }), reader = new FileReader();
    for (const [name, one] of kept) if (![a, b].includes(Number(name.split('/')[1]))) { kept.delete(name); gl.deleteTexture(await one); }
    return new Promise((resolve) => { reader.onload = () => resolve(reader.result.split(',')[1]); reader.readAsDataURL(blob); });
  };
}, [width, height]);
const frameAt = async (time) => {
  const i = Math.max(0, Math.min(times.length - 2, times.findLastIndex((one) => one <= time))), [a, b] = [times[i], times[i + 1]];
  return Buffer.from(await page.evaluate((all) => window.frame(...all), [a, b, Math.min(1, (time - a) / (b - a))]), 'base64');
};
if (what === 'make') {
  const [from, to, part = '0/1'] = rest, [mine, of] = part.split('/').map(Number), first = Math.round(from * FPS), last = Math.round(to * FPS), size = Math.ceil((last - first) / of);
  for (let i = first + mine * size; i < Math.min(last, first + (mine + 1) * size); i++) {
    const file = work(`film/${form}-frames/${String(i).padStart(5, '0')}.png`);
    if (!fs.existsSync(file)) fs.writeFileSync(file, await frameAt(play.at(i / FPS)));
  }
} else {
  const others = readJson(work(`film/times-${form}.json`)).filter((time) => time < times.at(-1) && !times.includes(time) && fs.existsSync(picture(time))), tiles = [], sums = [], half = Math.round(width / 2);
  for (let i = 0; i < 12; i++) {
    const time = others[Math.floor((i + 0.5) / 12 * others.length)], pair = [await frameAt(time), picture(time)], [mine, real] = await Promise.all(pair.map((one) => sharp(one).removeAlpha().resize(half).raw().toBuffer()));
    sums.push(real.reduce((sum, value, j) => sum + Math.abs(value - mine[j]), 0) / real.length);
    console.log(`${time}: ${sums.at(-1).toFixed(2)} of 255`);
    for (const one of pair) tiles.push(await sharp(one).extract({ left: Math.round(width * 0.4), top: Math.round(height * 0.4), width: 600, height: 340 }).toBuffer());
  }
  console.log(`mean ${(sums.reduce((a, b) => a + b) / sums.length).toFixed(2)}`);
  await sharp({ create: { width: 606 * 4, height: 346 * 6, channels: 3, background: '#fff' } }).composite(tiles.map((input, i) => ({ input, left: (i % 4) * 606, top: Math.floor(i / 4) * 346 }))).jpeg({ quality: 88 }).toFile(rest[1]);
}
await browser.close();
server.close();
