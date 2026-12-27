// Makes the files of the page from the finished pictures of the cover and of the metal frames: reads PNG files in
// WORK_DIR/cover/, and writes hand-* and plate-* in STILLS_DIR.
import fs from 'node:fs';
import sharp from 'sharp';
import { still, work } from '../lib/paths.mjs';

/** The pictures of the cover, and how much lower the quality of each is. Nobody sees it in the soft lights. */
const LOWER = { base: 0, strip: 1, face: 6, beam: 8, full: 0 };
/** The lowest and the highest quality that are tried. Nobody sees a difference above the highest one. */
const QUALITY = { avif: [18, 74], webp: [30, 86] };

const encode = (image, type, quality) => (type === 'avif'
  ? image.clone().avif({ quality, effort: 6, bitdepth: 10, chromaSubsampling: '4:4:4' })
  : image.clone().webp({ quality, alphaQuality: 70, effort: 6, smartSubsample: true })).toBuffer();

function write(name, data, quality) {
  fs.writeFileSync(still(name), data);
  console.log(`${name.padEnd(30)} ${(data.length / 1000).toFixed(1).padStart(6)} kB, quality ${quality}`);
}

/** Writes some layers in the best quality with which they have at most `most` kilobytes together. */
async function saveWithin(form, layers, width, type, most) {
  const images = await Promise.all(layers.map(async (layer) => {
    const image = sharp(work(`cover/${form}-${layer}.png`)).resize(width).toColourspace('rgb16');
    return sharp(await image.png({ compressionLevel: 1 }).toBuffer());
  }));
  let [low, high] = QUALITY[type], best = null;
  while (low <= high) {
    const quality = (low + high) >> 1;
    const files = await Promise.all(images.map((image, i) => encode(image, type, quality - LOWER[layers[i]])));
    if (files.reduce((sum, { length }) => sum + length, 0) <= most * 1000) {
      best = { files, quality };
      low = quality + 1;
    } else high = quality - 1;
  }
  if (!best) throw new Error(`hand-${form}-${width}.${type} does not fit into ${most} kB`);
  layers.forEach((layer, i) =>
    write(`hand-${form}-${layer}-${width}.${type}`, best.files[i], best.quality - LOWER[layer]));
}

/** Makes the files of one form of the cover in one type. `budgets` is described in make.mjs. */
export async function encodeCover(form, type, budgets) {
  for (const [width, [layers, full]] of Object.entries(budgets)) {
    await saveWithin(form, ['base', 'strip', 'face', 'beam'], Number(width), type, layers);
    await saveWithin(form, ['full'], Number(width), type, full);
  }
}

// ---- The frames ----

const PIXELS = 3; // for a px of the plate, whose side is 120 px
const MARGIN = 32; // px around the plate, for its shadow (--rim-out in home.css)
/** The brightest lamps are above on the left, so there are two shadows: [px to the right, px down, blur, strength]. */
const SHADOWS = {
  gold: [[9, 11, 5, 0.78], [2, 3, 1.4, 0.8]],
  steel: [[7, 9, 4.2, 0.74], [1.5, 2, 1.2, 0.8]],
  data: [[7, 9, 4.2, 0.74], [1.5, 2, 1.2, 0.8]],
};

async function shadowOf(alpha, [right, down, blur, strength]) {
  const [left, top] = [right, down].map((px) => Math.round((MARGIN + px) * PIXELS)), both = 2 * MARGIN * PIXELS;
  const { data, info: { width, height } } = await sharp(alpha)
    .extend({ left, top, right: both - left, bottom: both - top, background: 'black' })
    .blur(blur * PIXELS).toColourspace('b-w').raw().toBuffer({ resolveWithObject: true });
  const input = Buffer.alloc(data.length * 4);
  data.forEach((amount, i) => input.set([8, 0, 0, Math.round(amount * strength)], i * 4));
  return { input, raw: { width, height, channels: 4 } };
}

/** Puts a frame on its shadows, and writes its two files. */
export async function encodeFrame(kind) {
  const file = work(`cover/plate-${kind}.png`), alpha = await sharp(file).extractChannel(3).png().toBuffer();
  const shadows = await Promise.all(SHADOWS[kind].map((shadow) => shadowOf(alpha, shadow)));
  const empty = sharp({ create: { ...shadows[0].raw, background: { r: 8, g: 0, b: 0, alpha: 0 } } });
  const whole = empty.composite([...shadows, { input: file, left: MARGIN * PIXELS, top: MARGIN * PIXELS }]);
  const frame = sharp(await whole.png().toBuffer());
  const avif = frame.clone().avif({ quality: 70, effort: 7, chromaSubsampling: '4:4:4' });
  const webp = frame.clone().webp({ quality: 90, effort: 6, smartSubsample: true });
  write(`plate-${kind}.avif`, await avif.toBuffer(), 70);
  write(`plate-${kind}.webp`, await webp.toBuffer(), 90);
}
