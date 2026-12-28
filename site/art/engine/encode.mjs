// Makes the files of the page from the finished pictures, NAME.STATE.f32 in WORK_DIR:
//   see-pc-*, see-phone-*     the photograph in every paint
//   see-short-*               the wide one without its sides, for a low window
//   gem1-*                    what the ruby adds when it is brightest
//   seed-see-*                small blurred pictures for the HTML
//   source.json               the mark of the engine that they show (scripts/lib/home-stills.mjs)
// The widths are those that site/src/home-page/stills.mjs asks for. As WebP there is one width only.
import fs from 'node:fs';
import { RUBY } from './model/engine.js';
import { clamp } from './model/mesh.js';
import { imageOf, save, saveSeed, saveWithin } from '../lib/encode.mjs';
import { still, work } from '../lib/paths.mjs';
import { grain, shrink, toBytes, toWords } from '../lib/pixels.mjs';
import { FIRST_PAINT, VIEWS, onAxis, renderedSize, sizeOf } from './views.mjs';

/** The widths of a photograph and the most kilobytes for each, and the width that there is as WebP as well */
const PHOTOGRAPH = {
  'see-pc': { widths: { 4608: 400, 2880: 180, 2304: 130, 1536: 70 }, webp: 2304 },
  'see-phone': { widths: { 1206: 120, 804: 65 }, webp: 804 },
};
/** The quality of the pictures for a low window, which have no such limit, as AVIF and as WebP */
const SHORT = [60, 80];
/** What a low window shows of the wide photograph, in CSS pixels of its window ([data-low] in home.css) */
const LOW = { left: 600, width: 1200 };
const MOST_FOR_GLOW = 14; // kilobytes
const GLOW = { 'see-pc': 1.5, 'see-phone': 3 }; // pixels for one of CSS

function readPicture(name, state) {
  const { buffer, byteOffset, length } = fs.readFileSync(work(`${name}.${state}.f32`));
  return new Float32Array(buffer, byteOffset, length / 4);
}

/** An area in CSS pixels of the window of a view, as sharp takes it from the largest picture */
const areaOf = (view, [left, top, width, height]) => {
  const [x, y, w, h] = [left, top, width, height].map((length) => Math.round(length * VIEWS[view].scale));
  return { left: x, top: y, width: w, height: h };
};

/**
 * What the ruby adds to the photograph when it is brightest: a square around it, a little wider than its glow
 * (drawLights in finish.mjs), whose light ends in a circle. The page adds it to the photograph, more or less strongly.
 */
async function encodeGlow(form, view, lit, bright) {
  const size = sizeOf(view), [width, height] = size, { x, y, scale } = onAxis(view, size, RUBY.z);
  const added = shrink(bright.map((light, i) => Math.max(0, light - lit[i])), renderedSize(view), size);
  const radius = Math.ceil(0.52 * scale), left = Math.round(x) - radius, top = Math.round(y) - radius;
  const side = radius * 2, glow = new Float32Array(side * side * 3);
  for (let row = 0; row < side; row++) {
    for (let column = 0; column < side; column++) {
      const distance = Math.hypot(column + 0.5 - radius, row + 0.5 - radius);
      const share = clamp((radius - distance) / (radius * 0.12));
      const from = ((top + row) * width + left + column) * 3, to = (row * side + column) * 3;
      for (let c = 0; c < 3; c++) glow[to + c] = added[from + c] * share;
    }
  }
  const own = Math.round(side * GLOW[view] / VIEWS[view].scale);
  await saveWithin(`gem1-${form}.avif`, imageOf(toWords(glow), [side, side]).resize(own), MOST_FOR_GLOW);
  await saveWithin(`gem1-${form}.webp`, imageOf(toBytes(glow), [side, side]).resize(own), MOST_FOR_GLOW);
  const share = (length, whole) => `${(100 * length / whole).toFixed(3)}%`;
  const place = `left ${share(left, width)}, top ${share(top, height)}, width ${share(side, width)}`;
  console.log(`gem1-${form} is at ${place} of the photograph (.glow in home.css)`);
}

/** Makes all files of one photograph. `name` is that of its finished pictures. */
export async function encodePhotograph(name, view, paint) {
  const form = view.slice('see-'.length), size = sizeOf(view), rendered = renderedSize(view);
  const { widths, webp } = PHOTOGRAPH[view], lit = readPicture(name, 'lit');
  await Promise.all(Object.entries(widths).map(async ([key, most]) => {
    const width = Number(key), own = [width, Math.round(width * size[1] / size[0])];
    const picture = grain(shrink(lit, rendered, own), 0.006);
    await saveWithin(`${name}-${width}.avif`, imageOf(toWords(picture), own), most);
    if (width === webp) await saveWithin(`${name}-${width}.webp`, imageOf(toBytes(picture), own), most);
  }));

  // The others are made smaller from the largest size.
  const large = imageOf(toBytes(grain(shrink(lit, rendered, size), 0.004)), size);
  const low = areaOf(view, [LOW.left, 0, LOW.width, VIEWS[view].window[1]]);
  if (form === 'pc') {
    const short = large.clone().extract(low), [avif, asWebp] = SHORT;
    await Promise.all([2880, 1800, 1440, 960].map((width) =>
      save(`see-short-${paint}-${width}.avif`, short.clone().resize(width), avif)));
    await save(`see-short-${paint}-1440.webp`, short.clone().resize(1440), asWebp);
  }
  if (paint !== FIRST_PAINT) return;

  await encodeGlow(form, view, lit, readPicture(name, 'bright'));
  await saveSeed(`see-${form}`, large, form === 'pc' ? 128 : 64, 74);
  if (form === 'pc') await saveSeed('see-low', large.clone().extract(low), 72, 74);
}

/** Says which engine the pictures show: that of the export. */
export const saveSource = () => fs.copyFileSync(work('source.json'), still('source.json'));
