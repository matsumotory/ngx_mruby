// Makes the pictures of the way around the engine, which the home page shows by the scroll position, from Blender to
// the files of the page (src/home-page/film/).
//
//   node site/art/film/make.mjs STEP [FORM]
//
//   times      when the pictures of a form are taken: WORK_DIR/film/times-FORM.json
//   pictures   the pictures: WORK_DIR/film/FORM/. That takes hours, and goes on where it stopped.
//   sharp      larger ones for the places at which the film rests: WORK_DIR/film/FORM-sharp/
//   check      reads all of them, and removes those that are not whole or not there twice in a row
//   first      the first pictures with the ruby of the photograph: WORK_DIR/film/FORM-first/
//   moves      how each picture lies over the next one, for the pictures between them: WORK_DIR/film/moves-FORM.json
//   runs       the files with the pictures: src/home-page/film/reel/
//   stills     the larger ones: src/home-page/film/rests/, and before and after of each scene: panel-* in STILLS_DIR
//   signs      a small picture of each part, all in one file: src/home-page/film/signs/
//   paints     the tables that give all pictures another paint: src/home-page/film/paints/
//   shots      the few large pictures of the draft in art/draft/ (shots.json): WORK_DIR/film/FORM-shots/
//   depth      how near each point of them is: WORK_DIR/film/FORM-depth/
//   motion     where each point of a picture is in the next one (art/between/): WORK_DIR/film/FORM-motion/, or with a number
//              behind the form, for every so many pictures only, FORM-motion-NUMBER/
//
// FORM is `pc` for a wide window or `phone` for a tall one; without it, both. The steps need what
// `node site/art/engine/make.mjs export` leaves in WORK_DIR. lib/paths.mjs has the folders.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';
import { blender, readJson, reel, still, work, writeJson } from '../lib/paths.mjs';
import { SHEET, SIGNS } from '../../src/home-page/film/plan.js';
import { PANELS } from '../../src/home-page/panels.mjs';
import { withRuby } from './first.mjs';
import { pack } from './pack.mjs';

/**
 * The size of the pictures, and how many light paths a pixel of each gets; the sizes in which the page has them, `small`
 * for a slow line and `fine` for a screen with many pixels; and that of the larger ones for the places at which the film
 * rests
 */
const FORMS = {
  pc: { size: [1792, 896], paths: 14, kinds: { small: [896, 448], full: [1792, 896] }, sharp: [2560, 1280] },
  phone: { size: [1536, 3072], paths: 6, kinds: { small: [480, 960], full: [720, 1440], fine: [1216, 2432] }, sharp: [1536, 3072] },
};
const SHARP_PATHS = 40;
/** The size of a picture of shots.json, which has the pixels of a screen of 3840 x 2160, and that of how near its points are */
const SHOTS = { pc: { size: [4320, 2160], near: [640, 320] }, phone: { size: [1536, 3072], near: [320, 640] } }, SHOT_PATHS = 48;
/**
 * The kinds of files, the better one first, and the loss that is allowed in the pictures of each size (src/home-page/film/
 * index.js). Nearly every phone plays H.265: the others get the small pictures only.
 */
const CODECS = {
  pc: { AV1: { small: 46, full: 38 }, H265: { small: 33, full: 30 } },
  phone: { H265: { small: 33, full: 30, fine: 28 }, AV1: { small: 46 } },
};
const RUN = 12; // pictures from one whole picture to the next
/** The largest photograph of the first screen, for the ruby of the first pictures */
const PHOTOGRAPH = { pc: 'see-pc-midnight-4608.avif', phone: 'see-phone-midnight-1206.avif' };
const REST_QUALITY = 58;
/** The size of a small picture that stands for a part of the way, and its quality */
const SIGN = { pc: [640, 320], phone: [320, 640] }, SIGN_QUALITY = 45;
/** The moments of the pictures for the page without the way around the engine */
const PANEL_TIMES = Object.assign({}, ...Object.values(PANELS));
const PANEL_WIDTHS = { pc: [1280, 1920], phone: [800] };

/** The size of a map of motion.py */
const MAP = { pc: [1920, 960], phone: [768, 1536] };

const [step, only, every = 1] = process.argv.slice(2), forms = Object.keys(FORMS).filter((form) => form === (only ?? form));
const script = (name) => fileURLToPath(new URL(name, import.meta.url));
const timesOf = (form) => readJson(work(`film/times-${form}.json`));
const nameOf = (form, time) => `${form}-${String(Math.round(time * 100)).padStart(5, '0')}`;
const fileOf = (form, time, kind = '') => work(`film/${form}${kind}/${nameOf(form, time)}.png`);
/** The times at which the film rests (RESTS in times.py) */
const rests = () => /^RESTS = \[([^\]]*)\]/m.exec(fs.readFileSync(script('times.py'), 'utf8'))[1].split(',').filter((time) => time.trim()).map(Number);

/** The pictures in another size */
async function smaller(files, [width, height], folder) {
  const made = files.map((file) => work(`${folder}/${path.basename(file)}`)), left = files.map((file, i) => [file, made[i]]);
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let next = left.pop(); next; next = left.pop()) await sharp(next[0]).removeAlpha().resize(width, height).png({ compressionLevel: 1 }).toFile(next[1]);
  }));
  return made;
}

const STEPS = {
  times: (form) => blender(script('times.py'), [form, FORMS[form].size[0], work(`film/times-${form}.json`)]),
  pictures: (form) => {
    const { size, paths } = FORMS[form];
    blender(script('pictures.py'), [form, ...size, paths, work(`film/times-${form}.json`), work(`film/${form}`)]);
  },
  sharp: (form) => {
    const times = work('film/rests.json');
    writeJson(times, rests());
    blender(script('pictures.py'), [form, ...FORMS[form].sharp, SHARP_PATHS, times, work(`film/${form}-sharp`)]);
  },
  shots: (form) => blender(script('shots.py'), [form, ...SHOTS[form].size, SHOT_PATHS, script('shots.json'), work(`film/${form}-shots`)]),
  depth: (form) => blender(script('depth.py'), [form, ...SHOTS[form].near, script('shots.json'), work(`film/${form}-depth`)]),
  motion(form) {
    const list = work(`film/motion-${form}.json`), name = `film/${form}-motion${every > 1 ? `-${every}` : ''}`;
    writeJson(list, timesOf(form).filter((_, i) => i % every === 0));
    blender(script('../between/motion.py'), [form, ...MAP[form], list, work(name)]);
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
    const files = timesOf(form).map((time) => fileOf(form, time)), pictures = await withRuby(form, files, still(PHOTOGRAPH[form]));
    fs.mkdirSync(work(`film/${form}-first`), { recursive: true });
    await Promise.all(pictures.map((picture, i) => picture.png().toFile(work(`film/${form}-first/${path.basename(files[i])}`))));
  },
  moves: (form) => blender(script('moves.py'), [form, work(`film/times-${form}.json`), work(`film/${form}`), work(`film/moves-${form}.json`)]),
  async runs(form) {
    const times = timesOf(form), folder = path.dirname(reel('reel/x')), { size, kinds: sizes } = FORMS[form], files = {};
    for (const [kind, own] of Object.entries(sizes)) {
      const made = times.map((time) => [fileOf(form, time, '-first'), fileOf(form, time)].find((file) => fs.existsSync(file)));
      files[kind] = `${own}` === `${size}` ? made : await smaller(made, own, `film/${form}-${kind}`);
    }
    for (const file of fs.readdirSync(folder)) if (new RegExp(`^${form}[-.]`).test(file)) fs.rmSync(path.join(folder, file));
    const index = { times, runs: null, moves: readJson(work(`film/moves-${form}.json`)), codecs: {} };
    for (const [codec, losses] of Object.entries(CODECS[form])) {
      const kinds = index.codecs[codec.toLowerCase()] = [];
      for (const [kind, loss] of Object.entries(losses)) {
        const name = `${form}-${codec.toLowerCase()}-${kind}`, film = work(`film/${name}.mp4`), list = work(`film/${form}-${kind}.txt`);
        fs.writeFileSync(list, `${files[kind].join('\n')}\n`);
        blender(script('encode.py'), [film, codec, loss, RUN, ...sizes[kind], list]);
        const { runs, ...about } = pack(film, folder, name), bytes = about.sizes.reduce((a, b) => a + b);
        if (about.sizes.length !== times.length) throw new Error(`${about.sizes.length} pictures, but ${times.length} times`);
        if (`${index.runs ??= runs}` !== `${runs}`) throw new Error('the runs are not the same in all files');
        kinds.push(about);
        console.log(`${name}: ${about.codec}, ${times.length} pictures in ${runs.length} runs, ${(bytes / 1e6).toFixed(2)} MB`);
      }
    }
    fs.writeFileSync(path.join(folder, `${form}.json`), `${JSON.stringify(index)}\n`);
  },
  async stills(form) {
    for (const time of rests()) {
      const picture = await sharp(fileOf(form, time, '-sharp')).removeAlpha().avif({ quality: REST_QUALITY, effort: 8, bitdepth: 10 }).toBuffer();
      fs.writeFileSync(reel(`rests/${nameOf(form, time)}.avif`), picture);
    }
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
