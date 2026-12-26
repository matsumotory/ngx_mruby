// Makes the pictures of the engine for the first act of the home page: photographs that Blender renders from the
// shapes, the paints and the camera of the engine that the page draws (site/src/home-page/engine/).
//
//   node site/art/engine/make.mjs [STEP] [VIEW] [PAINT]
//
//   export   what Blender needs, into WORK_DIR
//   render   three renders for each photograph: the engine, what stands behind it, and the ruby once more
//   finish   from their light to finished pictures in the size of the render
//   encode   the files of the page, into STILLS_DIR
//   draft    not a step on the way: a small quick render, to judge a change of the light or of a paint. It writes
//            WORK_DIR/draft/VIEW-PAINT.png.
//
// Without STEP, or with `all`, the first four in this order. VIEW (see-pc or see-phone) and PAINT leave the others
// out. After a change of the engine, every photograph has to be made again. lib/paths.mjs has the folders.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { RUBY } from '../../src/home-page/engine/engine.js';
import { imageOf } from '../lib/encode.mjs';
import { blender, work } from '../lib/paths.mjs';
import { toBytes } from '../lib/pixels.mjs';
import { encodePhotograph, saveSource } from './encode.mjs';
import { exportEngine } from './export.mjs';
import { finish } from './finish.mjs';
import { FIRST_PAINT, PAINTS, VIEWS, onAxis, renderedSize, sizeOf } from './views.mjs';

const [step = 'all', onlyView, onlyPaint] = process.argv.slice(2);
const all = Object.keys(VIEWS).flatMap((view) => PAINTS.map((paint) => ({ name: `${view}-${paint}`, view, paint })));
const photographs = all.filter(({ view, paint }) => view === (onlyView ?? view) && paint === (onlyPaint ?? paint));

function render(name, layer, { file = layer, ...options }) {
  const start = performance.now(), given = { ...options, layer, out: work(`${name}.${file}.exr`) };
  blender(
    fileURLToPath(new URL('blender/render.py', import.meta.url)),
    Object.entries(given).flatMap(([option, value]) => [`--${option}`, value]),
  );
  console.log(`${name}.${file}.exr: ${Math.round((performance.now() - start) / 1000)} s`);
}

const STEPS = {
  export: exportEngine,
  render() {
    for (const { name, view, paint } of photographs) {
      const both = { view, paint, width: renderedSize(view)[0], noise: 0.012 };
      render(name, 'front', { ...both, samples: 128, seconds: 150 });
      render(name, 'rear', { ...both, samples: 96, seconds: 120 });
      // The light in the ruby takes so many ways that its picture has much more noise. So a square around it, a little
      // larger than its gold ring, is rendered again with ten times the samples.
      const size = sizeOf(view), { x, y, scale } = onAxis(view, size, RUBY.z + 0.06), half = 1.45 * RUBY.radius * scale;
      const crop = [x - half, y - half, x + half, y + half].map((at, i) => (at / size[i % 2]).toFixed(5)).join();
      render(name, 'front', { ...both, samples: 1200, noise: 0.003, seconds: 50, seed: 2, crop, file: 'ruby' });
    }
  },
  finish() {
    for (const { name, view, paint } of photographs) {
      const states = paint === FIRST_PAINT ? ['lit', 'dark', 'bare', 'bright'] : ['lit'];
      const pictures = finish(name, view, states);
      for (const state of states) fs.writeFileSync(work(`${name}.${state}.f32`), pictures[state]);
    }
  },
  async encode() {
    for (const { name, view, paint } of photographs) await encodePhotograph(name, view, paint);
    if (photographs.length === all.length) saveSource();
  },
  async draft() {
    for (const { name, view, paint } of photographs) {
      const draft = `draft/${name}`, options = { view, paint, width: sizeOf(view)[0] / 2 };
      for (const layer of ['front', 'rear']) {
        render(draft, layer, { ...options, samples: 96, noise: 0.012, seconds: 40 });
      }
      const { width, height, lit } = finish(draft, view, ['lit'], true);
      await imageOf(toBytes(lit), [width, height]).png().toFile(work(`${draft}.png`));
      console.log(work(`${draft}.png`));
    }
  },
};

const steps = step === 'all' ? ['export', 'render', 'finish', 'encode'] : [step];
if (!STEPS[steps[0]] || !photographs.length) throw new Error('usage: make.mjs [STEP] [VIEW] [PAINT]');
for (const name of steps) await STEPS[name]();
