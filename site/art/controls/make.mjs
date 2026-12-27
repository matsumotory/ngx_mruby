// Makes the pictures of the parts that a reader uses on the home page: the jewel, which is a button and a lamp, and the
// glass tube, in which one writes. Blender renders both.
//
//   node site/art/controls/make.mjs [PART]
//
// PART is one of PARTS and leaves the other one out. Each goes from the render to the files of the page, jewel-on.*,
// jewel-off.* and tube.* in STILLS_DIR. The colors of the paints come from WORK_DIR/paint.json, which
// `node site/art/engine/make.mjs export` writes. lib/paths.mjs has the folders and the place of Blender.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';
import { facets } from '../../src/home-page/engine/ruby.js';
import { blender, still, work, writeJson } from '../lib/paths.mjs';

/** The light paths for a pixel, and the pictures that each script makes */
const PARTS = {
  jewel: { samples: 2048, pictures: ['jewel-on', 'jewel-off'] },
  tube: { samples: 1024, pictures: ['tube'] },
};

async function encode(name) {
  const image = sharp(work(`controls/${name}.png`));
  for (const [type, data] of Object.entries({
    avif: await image.clone().avif({ quality: 66, effort: 8, chromaSubsampling: '4:4:4' }).toBuffer(),
    webp: await image.clone().webp({ quality: 88, effort: 6, smartSubsample: true }).toBuffer(),
  })) {
    fs.writeFileSync(still(`${name}.${type}`), data);
    console.log(`${`${name}.${type}`.padEnd(16)} ${(data.length / 1000).toFixed(1).padStart(5)} kB`);
  }
}

const [only] = process.argv.slice(2), chosen = Object.keys(PARTS).filter((part) => part === (only ?? part));
if (!chosen.length) throw new Error('usage: make.mjs [PART]');
writeJson(work('facets.json'), facets());
for (const part of chosen) {
  const start = performance.now(), { samples, pictures } = PARTS[part];
  blender(fileURLToPath(new URL(`${part}.py`, import.meta.url)), [samples, work(`controls/${part}.exr`)]);
  console.log(`${part}: ${Math.round((performance.now() - start) / 1000)} s`);
  for (const name of pictures) await encode(name);
}
