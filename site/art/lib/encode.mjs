// Writes pictures as the files of the page, into STILLS_DIR.
import fs from 'node:fs';
import sharp from 'sharp';
import { still } from './paths.mjs';

/** Bytes or words (pixels.mjs) as a picture that sharp can work with */
export const imageOf = (numbers, [width, height]) => {
  const image = sharp(numbers, { raw: { width, height, channels: 3 } });
  return numbers instanceof Uint16Array ? image.toColourspace('rgb16') : image;
};

const encode = (name, image, quality, chroma) => (name.endsWith('.avif')
  ? image.clone().avif({ quality, effort: 8, chromaSubsampling: chroma, bitdepth: 10 })
  : image.clone().webp({ quality, effort: 6, smartSubsample: true })).toBuffer();

function write(name, data, quality) {
  fs.writeFileSync(still(name), data);
  console.log(`${name.padEnd(32)} ${(data.length / 1000).toFixed(1).padStart(6)} kB, quality ${quality}`);
}

/** Writes one file, whose type follows from its name. A dark picture does with half of the colors, chroma 4:2:0. */
export async function save(name, image, quality, chroma = '4:4:4') {
  write(name, await encode(name, image, quality, chroma), quality);
}

/** Writes one file in the best quality with which it has at most `most` kilobytes. */
export async function saveWithin(name, image, most) {
  // Nobody sees a difference above the highest quality.
  let low = 40, high = name.endsWith('.avif') ? 80 : 88, best = null;
  while (low <= high) {
    const quality = (low + high) >> 1, data = await encode(name, image, quality, '4:4:4');
    if (data.length <= most * 1000) {
      best = { data, quality };
      low = quality + 1;
    } else high = quality - 1;
  }
  if (!best) throw new Error(`${name} has more than ${most} kB even in the lowest quality`);
  write(name, best.data, best.quality);
}

/** Writes a small blurred picture, which stands in the HTML until the real one is there. */
export async function saveSeed(name, image, width, quality) {
  // With 16 bits, because every step rounds down. The least amplitude lets the blur reach to its far end.
  const small = image.clone().pipelineColourspace('rgb16').resize(width)
    .blur({ sigma: 1.1, minAmplitude: 0.01, precision: 'float' });
  write(`seed-${name}.webp`, await small.webp({ quality, effort: 6 }).toBuffer(), quality);
}
