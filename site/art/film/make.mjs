// Makes the pictures of the way around the engine, which the home page shows by the scroll position, from Blender to
// the files of the page (src/home-page/film/).
//
//   node site/art/film/make.mjs STEP [FORM]
//
//   machine    the shape of the machine, where its parts and the camera are on the whole way, and the lights that fly:
//              FORM-machine.bin in src/home-page/film/reel/
//   times      when the pictures of a form are taken (choose.mjs), from the machine: WORK_DIR/film/times-FORM.json
//   pictures   the pictures: WORK_DIR/film/FORM/. That takes hours, and goes on where it stopped.
//   sharp      larger ones for the parts of the page without the film: WORK_DIR/film/FORM-sharp/
//   check      reads all of them, and removes those that are not whole or not there twice in a row
//   first      the first pictures with the ruby of the photograph: WORK_DIR/film/FORM-first/
//   runs       the files with the pictures: src/home-page/film/reel/
//   stills     before and after of each scene, for the page without the film: panel-* in STILLS_DIR
//   signs      a small picture of each part, all in one file: src/home-page/film/signs/
//   paints     the tables that give all pictures another paint: src/home-page/film/paints/
//   compare    how far what the page draws is from pictures of the same moments: WORK_DIR/film/compare-FORM.jpg
//
// FORM is `pc` for a wide window or `phone` for a tall one; without it, both. The steps need what
// `node site/art/engine/make.mjs export` leaves in WORK_DIR. lib/paths.mjs has the folders.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';
import { blender, readJson, reel, still, work, writeJson } from '../lib/paths.mjs';
import { END, SHEET, SIGNS } from '../../src/home-page/film/plan.js';
import { PANELS } from '../../src/home-page/panels.mjs';
import { SIZE } from './canvas.mjs';
import { choose } from './choose.mjs';
import { compare } from './compare.mjs';
import { writePace } from './pace.mjs';
import { withRuby } from './first.mjs';
import { pack } from './pack.mjs';

/**
 * The size of the pictures, and how many light paths a pixel gets from a time on: more of them make the facets of the ruby
 * clearer, and nothing else; the sizes in which the page has the pictures, `small` for a slow line and `fine` for a screen
 * with many pixels; and that of some with more light paths, for `stills` and `signs`
 */
const FORMS = {
  pc: { size: [3840, 1920], paths: [[0, 48], [9, 6], [103, 16]], kinds: { small: [960, 480], full: [1920, 960], fine: [3840, 1920] }, sharp: [2560, 1280] },
  phone: { size: [1536, 3072], paths: [[0, 32], [9.2, 12], [57.6, 6], [103, 16]], kinds: { small: [480, 960], full: [720, 1440], fine: [1344, 2688] }, sharp: [1536, 3072] },
};
const SHARP_PATHS = 40, COMPARED = 10; // and every so many gaps between two pictures are looked at by `compare`
/**
 * The kinds of files, the better one first, and the loss that is allowed in the pictures of each size (src/home-page/film/
 * index.js). Nearly every phone plays H.265: the others get the small pictures only.
 */
const CODECS = {
  pc: { H265: { small: 33, full: 30, fine: 27 }, AV1: { small: 46, full: 38 } },
  phone: { H265: { small: 33, full: 30, fine: 26 }, AV1: { small: 46 } },
};
/** The width for which times.py chooses the times at which the machine is known */
const TIMES_FOR = { pc: 1792, phone: 1536 };
const RUN = 6;   // pictures from one whole picture to the next
const FEWER = 0.2; // of the triangles stay in the shape that the browser gets
/** The largest photograph of the first screen, for the ruby of the first pictures */
const PHOTOGRAPH = { pc: 'see-pc-midnight-4608.avif', phone: 'see-phone-midnight-1206.avif' };
/** The size of a small picture that stands for a part of the way, and its quality */
const SIGN = { pc: [640, 320], phone: [320, 640] }, SIGN_QUALITY = 45;
/** The moments of the pictures for the page without the way around the engine */
const PANEL_TIMES = Object.assign({}, ...Object.values(PANELS));
const PANEL_WIDTHS = { pc: [1280, 1920], phone: [800] };

const [step, only] = process.argv.slice(2), forms = Object.keys(FORMS).filter((form) => form === (only ?? form));
const script = (name) => fileURLToPath(new URL(name, import.meta.url));
const timesOf = (form) => readJson(work(`film/times-${form}.json`)), machineOf = (form) => reel(`reel/${form}-machine.bin`);
const nameOf = (form, time) => `${form}-${String(Math.round(time * 100)).padStart(5, '0')}`;
const fileOf = (form, time, kind = '') => work(`film/${form}${kind}/${nameOf(form, time)}.png`);
/** The times of the pictures with more light paths (RESTS in times.py) */
const rests = () => /^RESTS = \[([^\]]*)\]/m.exec(fs.readFileSync(script('times.py'), 'utf8'))[1].split(',').filter((time) => time.trim()).map(Number);

/** The pictures as they are, all in one folder */
const gathered = (files, folder) => files.map((file) => {
  const to = work(`${folder}/${path.basename(file)}`);
  fs.rmSync(to, { force: true });
  fs.copyFileSync(file, to, fs.constants.COPYFILE_FICLONE);
  return to;
});
/** The pictures in another size */
async function smaller(files, [width, height], folder) {
  const made = files.map((file) => work(`${folder}/${path.basename(file)}`)), left = files.map((file, i) => [file, made[i]]);
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let next = left.pop(); next; next = left.pop()) await sharp(next[0]).removeAlpha().resize(width, height).png({ compressionLevel: 1 }).toFile(next[1]);
  }));
  return made;
}

const STEPS = {
  machine(form) {
    const times = work(`film/all-${form}.json`);
    blender(script('times.py'), [form, TIMES_FOR[form], times]);
    blender(script('machine.py'), [form, times, machineOf(form), FEWER, work(`film/shine-${form}.json`)]);
  },
  async times(form) {
    const times = await choose(machineOf(form), readJson(work(`film/shine-${form}.json`)), END);
    writeJson(work(`film/times-${form}.json`), times);
    console.log(`${form}: ${times.length} pictures`);
  },
  // Without the lights that fly: the page adds them.
  pictures: (form) => {
    const { size, paths } = FORMS[form];
    paths.forEach(([from, count], i) => {
      const some = work(`film/times-${form}-${i}.json`);
      writeJson(some, timesOf(form).filter((time) => time >= from && time < (paths[i + 1]?.[0] ?? Infinity)));
      blender(script('pictures.py'), [form, ...size, count, some, work(`film/${form}`), 'without-lights']);
    });
  },
  sharp: (form) => {
    const times = work('film/rests.json');
    writeJson(times, rests());
    blender(script('pictures.py'), [form, ...FORMS[form].sharp, SHARP_PATHS, times, work(`film/${form}-sharp`)]);
  },
  async check(form) {
    for (const [times, kind, [width, height]] of [[timesOf(form), '', FORMS[form].size], [rests(), '-sharp', FORMS[form].sharp]]) {
      for (const time of times) {
        const file = fileOf(form, time, kind);
        if (!fs.existsSync(file)) {
          console.log(`${path.basename(file)}${kind} is missing`);
          continue;
        }
        try {
          const { data, info } = await sharp(file, { failOn: 'truncated' }).removeAlpha().raw().toBuffer({ resolveWithObject: true });
          if (info.width !== width || info.height !== height || !data.length) throw new Error(`${info.width} x ${info.height}`);
        } catch (error) {
          console.log(`${path.basename(file)}${kind} is not whole (${error.message}): make it again`);
          fs.rmSync(file);
        }
      }
    }
  },
  async first(form) {
    const files = timesOf(form).map((time) => fileOf(form, time)), pictures = await withRuby(form, timesOf(form), files, still(PHOTOGRAPH[form]));
    fs.mkdirSync(work(`film/${form}-first`), { recursive: true });
    await Promise.all(pictures.map((picture, i) => picture.png().toFile(work(`film/${form}-first/${path.basename(files[i])}`))));
  },
  async runs(form) {
    const times = timesOf(form), folder = path.dirname(reel('reel/x')), { size, kinds: sizes } = FORMS[form], files = {};
    for (const [kind, own] of Object.entries(sizes)) {
      const made = times.map((time) => [fileOf(form, time, '-first'), fileOf(form, time)].find((file) => fs.existsSync(file)));
      files[kind] = `${own}` === `${size}` ? gathered(made, `film/${form}-${kind}`) : await smaller(made, own, `film/${form}-${kind}`);
    }
    for (const file of fs.readdirSync(folder)) if (new RegExp(`^${form}(?!-machine)[-.]`).test(file)) fs.rmSync(path.join(folder, file));
    const index = { times, machine: fs.statSync(machineOf(form)).size, runs: null, codecs: {} };
    for (const [codec, losses] of Object.entries(CODECS[form])) {
      const kinds = [];
      for (const [kind, loss] of Object.entries(losses)) {
        const name = `${form}-${codec.toLowerCase()}-${kind}`, film = work(`film/${name}.mp4`), list = work(`film/${form}-${kind}.txt`);
        fs.writeFileSync(list, `${files[kind].join('\n')}\n`);
        blender(script('encode.py'), [film, codec, loss, RUN, ...sizes[kind], list]);
        const { runs, ...about } = pack(film, folder, name), bytes = about.sizes.reduce((a, b) => a + b);
        if (about.sizes.length !== times.length) throw new Error(`${about.sizes.length} pictures, but ${times.length} times`);
        if (`${index.runs ??= runs}` !== `${runs}`) { // The encoder has begun a run where the light changes at once. check-home.mjs fails without this size.
          for (const n of runs.keys()) fs.rmSync(path.join(folder, `${name}-${String(n).padStart(2, '0')}.bin`));
          console.log(`${name}: left out, its runs are not those of the others`);
          break;
        }
        kinds.push(about);
        console.log(`${name}: ${about.codec}, ${times.length} pictures in ${runs.length} runs, ${(bytes / 1e6).toFixed(2)} MB`);
      }
      if (kinds.length) index.codecs[codec.toLowerCase()] = kinds;
    }
    fs.writeFileSync(path.join(folder, `${form}.json`), `${JSON.stringify(index)}\n`);
  },
  async stills(form) {
    for (const [name, time] of Object.entries(PANEL_TIMES)) {
      const picture = sharp(fileOf(form, time, '-sharp')).removeAlpha(), [narrow] = PANEL_WIDTHS[form], panel = (width, type) => still(`panel-${form}-${name}-${width}.${type}`);
      for (const width of PANEL_WIDTHS[form]) await picture.clone().resize(width).avif({ quality: 56, effort: 8, bitdepth: 10 }).toFile(panel(width, 'avif'));
      await picture.clone().resize(narrow).webp({ quality: 78, effort: 6, smartSubsample: true }).toFile(panel(narrow, 'webp'));
    }
  },
  async signs(form) {
    const [across, down] = SHEET[form], [width, height] = SIGN[form];
    const cells = await Promise.all(SIGNS.map((time) => sharp(fileOf(form, time, '-sharp')).removeAlpha().resize(width, height).png().toBuffer()));
    const sheet = await sharp({ create: { width: across * width, height: down * height, channels: 3, background: '#000' } })
      .composite(cells.map((input, i) => ({ input, left: (i % across) * width, top: Math.floor(i / across) * height }))).png().toBuffer();
    fs.mkdirSync(reel('signs'), { recursive: true });
    fs.writeFileSync(reel(`signs/${form}.avif`), await sharp(sheet).removeAlpha().avif({ quality: SIGN_QUALITY, effort: 8 }).toBuffer());
  },
  async compare(form) {
    const keys = timesOf(form), known = readJson(work(`film/all-${form}.json`)), list = work('film/compared.json');
    const between = keys.map((key, i) => known.filter((time) => time > key && time < keys[i + 1])).filter(({ length }) => length);
    const times = between.filter((_, i) => i % COMPARED === 0).map((some) => some[some.length >> 1]);
    writeJson(list, times);
    fs.rmSync(work(`film/${form}-compared`), { recursive: true, force: true }); // They would be those of an earlier look.
    blender(script('pictures.py'), [form, ...SIZE[form], SHARP_PATHS, list, work(`film/${form}-compared`)]);
    await compare(form, { machine: machineOf(form), times, keys, pictureOf: (time) => fileOf(form, time), realOf: (time) => fileOf(form, time, '-compared'), out: work(`film/compare-${form}.jpg`) });
  },
  pace(form) {
    if (form === forms[0]) writePace();
  },
  paints(form) {
    if (form !== forms[0]) return;
    const pairs = work('film/paints'), others = ['gunmetal', 'candy'];
    for (const scheme of ['midnight', ...others]) blender(script('paint_pairs.py'), [scheme, pairs]);
    for (const scheme of others) blender(script('paint_table.py'), [pairs, scheme, reel(`paints/${scheme}.bin`), work(`film/paints-${scheme}.png`)]);
  },
};
if (!STEPS[step] || !forms.length) {
  console.error(`make.mjs: a step (${Object.keys(STEPS).join(', ')}), and a form (${Object.keys(FORMS).join(', ')}) or none`);
  process.exit(2);
}
for (const form of forms) await STEPS[step](form);
