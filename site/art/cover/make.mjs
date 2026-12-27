// Makes the pictures of the cover of the engine for the third act of the home page, of the metal frames of the two
// plates that lie on it, and of a silver plate for data. Blender renders all of them.
//
//   node site/art/cover/make.mjs [STEP] [FORM]
//
//   render   the light of each form of the cover: FORM.exr in WORK_DIR/cover/
//   grade    from its light to its pictures: FORM-LAYER.png
//   encode   from them to the files of the page: hand-FORM-LAYER-WIDTH.avif and .webp in STILLS_DIR
//   frames   the frames and the silver plate from the render to the files of the page: plate-gold.*, plate-steel.* and
//            plate-data.*
//
// Without STEP, or with `all`, all of them in this order. FORM is one of FORMS or FRAMES and leaves the others out. The
// colors of the paints come from WORK_DIR/paint.json, which `node site/art/engine/make.mjs export` writes.
// lib/paths.mjs has the folders and the place of Blender.
import { fileURLToPath } from 'node:url';
import { blender, work } from '../lib/paths.mjs';
import { encodeCover, encodeFrame } from './encode.mjs';

/**
 * The cover with the name for a wide window and for a tall one, and without the name for the windows between them,
 * which would cut it.
 *
 *   width     of the render, in pixels
 *   samples   the light paths for a pixel at most. A pixel with less than `noise` is done earlier.
 *   avif      for each width of the files, the most kilobytes of the four layers together, and of the one picture
 *   webp      the same. There is only one width, for browsers without AVIF.
 */
const FORMS = {
  pc: {
    width: 2880, samples: 320, noise: 0.008,
    avif: { 1536: [119, 70], 2304: [181, 110], 2880: [220, 136] }, webp: { 2304: [224, 135] },
  },
  phone: {
    width: 1206, samples: 512, noise: 0.006,
    avif: { 804: [89, 54], 1206: [135, 81] }, webp: { 804: [89, 54] },
  },
  bare: {
    width: 2304, samples: 256, noise: 0.008,
    avif: { 1536: [106, 57], 2304: [154, 85] }, webp: { 1536: [118, 70] },
  },
};
const FRAMES = ['gold', 'steel', 'data'], FRAME_SAMPLES = 1024;

const [step = 'all', only] = process.argv.slice(2);
const chosen = (names) => names.filter((name) => name === (only ?? name));
const forms = chosen(Object.keys(FORMS)), frames = chosen(FRAMES);

function run(script, name, options) {
  const start = performance.now(), file = work(`cover/${name}.exr`);
  blender(fileURLToPath(new URL(script, import.meta.url)), [...options, file]);
  console.log(`${script} ${name}: ${Math.round((performance.now() - start) / 1000)} s`);
}

const STEPS = {
  render() {
    for (const form of forms) {
      const { width, samples, noise } = FORMS[form];
      run('scene.py', form, [form, width, samples, noise]);
    }
  },
  grade() {
    for (const form of forms) run('grade.py', form, [form, FORMS[form].width]);
  },
  async encode() {
    for (const form of forms) {
      for (const type of ['avif', 'webp']) await encodeCover(form, type, FORMS[form][type]);
    }
  },
  async frames() {
    for (const kind of frames) {
      run('frame.py', `plate-${kind}`, [kind, FRAME_SAMPLES]);
      await encodeFrame(kind);
    }
  },
};

const steps = step === 'all' ? Object.keys(STEPS) : [step];
if (!STEPS[steps[0]] || !(forms.length + frames.length)) throw new Error('usage: make.mjs [STEP] [FORM]');
for (const name of steps) await STEPS[name]();
