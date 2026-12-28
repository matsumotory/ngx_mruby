// Makes the samples of the three paints on the home page, samples.avif and samples.webp in STILLS_DIR.
//
//   node site/art/samples/make.mjs
//
// It needs what `node site/art/engine/make.mjs export` leaves in WORK_DIR (lib/paths.mjs).
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';
import { blender, still, work } from '../lib/paths.mjs';

const picture = work('samples/samples.png');
blender(fileURLToPath(new URL('samples.py', import.meta.url)), [1024, picture]);
for (const [type, options] of [['avif', { quality: 62, effort: 9 }], ['webp', { quality: 84, effort: 6 }]]) {
  fs.writeFileSync(still(`samples.${type}`), await sharp(picture)[type](options).toBuffer());
}
