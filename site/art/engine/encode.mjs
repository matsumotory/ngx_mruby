// Makes the files of the page from the finished pictures, NAME.STATE.f32 in WORK_DIR:
//   see-pc-*, see-phone-*     the photograph in every paint
//   see-short-*, dark-short   the wide one without its sides, for a low window
//   dark-*                    before the lights go on
//   gem0-*, beam0-*           parts of the photograph without the light of the ruby and without the red light
//   gem1-*                    what the ruby adds when it is brightest
//   seed-dark-*               small blurred pictures for the HTML
//   source.json               the number of the engine that they show (scripts/lib/home-stills.mjs)
// The widths are those that site/src/home-page/stills.mjs asks for. As WebP there is one width only.
import fs from 'node:fs';
import { RUBY } from '../../src/home-page/engine/engine.js';
import { clamp } from '../../src/home-page/engine/mesh.js';
import { imageOf, save, saveSeed, saveWithin } from '../lib/encode.mjs';
import { still, work } from '../lib/paths.mjs';
import { grain, shrink, toBytes, toWords } from '../lib/pixels.mjs';
import { FIRST_PAINT, VIEWS, onAxis, renderedSize, sizeOf } from './views.mjs';

/** The widths of a photograph and the most kilobytes for each, and the width that there is as WebP as well */
const PHOTOGRAPH = {
  'see-pc': { widths: { 2880: 180, 2304: 130, 1536: 70 }, webp: 2304 },
  'see-phone': { widths: { 1206: 120, 804: 65 }, webp: 804 },
};
/** The qualities of the pictures that have no such limit, as AVIF and as WebP */
const QUALITY = {
  short: [60, 80], darkShort: [40, 58],
  dark: { 'see-pc': [48, 66], 'see-phone': [38, 56] }, part: { 'see-pc': [52, 76], 'see-phone': [48, 72] },
};
/** What a low window shows of the wide photograph, in CSS pixels of its window (PHOTOGRAPHS.low in descent/path.js) */
const LOW = { left: 446, width: 1200 };
/**
 * The parts, [left, top, width, height] in CSS pixels of the window of the view, and the pixels of the file for one of
 * them. home.css has the same places as shares of the photograph: .ruby-off and .beam-off.
 */
const PARTS = {
  'see-pc': { ruby: [1158, 344, 130, 130], beam: [1040, 576, 300, 324], scale: 1.2 },
  'see-phone': { ruby: [228, 305, 80, 80], beam: [154, 448, 190, 492], scale: 2.2 },
};
const MOST_FOR_GLOW = 14; // kilobytes

function readPicture(name, state) {
  const { buffer, byteOffset, length } = fs.readFileSync(work(`${name}.${state}.f32`));
  return new Float32Array(buffer, byteOffset, length / 4);
}

/** An area in CSS pixels of the window of a view, as sharp takes it from the largest picture */
const areaOf = (view, [left, top, width, height]) => {
  const [x, y, w, h] = [left, top, width, height].map((length) => Math.round(length * VIEWS[view].scale));
  return { left: x, top: y, width: w, height: h };
};

/** Two files, as AVIF and as WebP */
const saveBoth = (name, image, [avif, webp], chroma) =>
  Promise.all([save(`${name}.avif`, image, avif, chroma), save(`${name}.webp`, image, webp)]);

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
  await saveWithin(`gem1-${form}.avif`, imageOf(toWords(glow), [side, side]), MOST_FOR_GLOW);
  await saveWithin(`gem1-${form}.webp`, imageOf(toBytes(glow), [side, side]), MOST_FOR_GLOW);
  const share = (length, whole) => `${(100 * length / whole).toFixed(3)}%`;
  const place = `left ${share(left, width)}, top ${share(top, height)}, width ${share(side, width)}`;
  console.log(`gem1-${form} is at ${place} of the photograph (.ruby-glow in home.css)`);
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

  // All others are made smaller from pictures in the largest size.
  const large = (picture) => imageOf(toBytes(grain(shrink(picture, rendered, size), 0.004)), size);
  const low = areaOf(view, [LOW.left, 0, LOW.width, VIEWS[view].window[1]]);
  if (form === 'pc') {
    const short = large(lit).extract(low), [avif, asWebp] = QUALITY.short;
    await Promise.all([1800, 1440, 960].map((width) =>
      save(`see-short-${paint}-${width}.avif`, short.clone().resize(width), avif)));
    await save(`see-short-${paint}-1440.webp`, short.clone().resize(1440), asWebp);
  }
  if (paint !== FIRST_PAINT) return;

  await encodeGlow(form, view, lit, readPicture(name, 'bright'));
  const dark = large(readPicture(name, 'dark')), bare = large(readPicture(name, 'bare'));
  const smallest = Math.min(...Object.keys(widths)), { ruby, beam, scale } = PARTS[view];
  await saveBoth(`dark-${form}-${smallest}`, dark.clone().resize(smallest), QUALITY.dark[view], '4:2:0');
  const part = (image, area) => image.clone().extract(areaOf(view, area)).resize(Math.round(area[2] * scale));
  await saveBoth(`gem0-${form}`, part(dark, ruby), QUALITY.part[view]);
  await saveBoth(`beam0-${form}`, part(bare, beam), QUALITY.part[view]);
  await saveSeed(`dark-${form}`, dark, form === 'pc' ? 128 : 64, 74);
  if (form === 'pc') {
    const darkLow = dark.clone().extract(low);
    await saveBoth('dark-short-960', darkLow.clone().resize(960), QUALITY.darkShort, '4:2:0');
    await saveSeed('dark-low', darkLow, 72, 74);
  }
}

/** Says which engine the pictures show: that of the export. */
export const saveSource = () => fs.copyFileSync(work('source.json'), still('source.json'));
