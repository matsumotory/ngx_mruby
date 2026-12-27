// Makes the pictures of the second act of the home page, the inside of the engine. The page draws it while the reader
// scrolls (site/src/home-page/inside/), and these pictures come from the same modules:
//   decide-*       its three scenes, each when the ruby has just refused a request, for a page that stands still and
//                  for a browser that cannot draw the act, or not yet
//   seed-scene-*   small blurred pictures of the start of each scene, which stand in the HTML until the act is drawn
//
//   node site/art/scenes/make.mjs [STEP]
//
//   draw     the pictures as PNG files, into WORK_DIR
//   encode   the files of the page, into STILLS_DIR
//
// Without STEP, both. lib/paths.mjs has the folders.
import fs from 'node:fs';
import sharp from 'sharp';
import { CUES } from '../../src/home-page/inside/cues.js';
import { bytesOf, withPage } from '../lib/browser.mjs';
import { save, saveSeed } from '../lib/encode.mjs';
import { work } from '../lib/paths.mjs';

/**
 * The finished pictures: which of the two sets, the size in pixels, the two widths of the files, and their quality as
 * AVIF and as WebP. As WebP there is only the narrower one. `short` is for a phone with the bars of its browser and
 * for an upright tablet (site/src/home-page/stills.mjs).
 */
const SCENES = {
  pc: { layout: 'wide', size: [1920, 1200], widths: [1920, 1280], quality: [50, 76] },
  phone: { layout: 'tall', size: [1206, 2622], widths: [1206, 804], quality: [44, 70] },
  short: { layout: 'tall', size: [1206, 2053], widths: [1206, 804], quality: [44, 70] },
};
/** The small ones: the size of the window, and the width of the file */
const SEEDS = {
  pc: { layout: 'wide', size: [1440, 900], width: 144 },
  phone: { layout: 'tall', size: [402, 874], width: 64 },
};
/** When the view has come to each scene, and no request has reached the ruby yet */
const STARTS = [0.045, CUES.pan1[1] + 0.003, CUES.pan2[1] + 0.003];

/** Draws the act at some times (0 to 1), and writes the files NAME-1.png, NAME-2.png and so on. */
async function drawAt(page, name, times, { layout, size }) {
  const pictures = await page.evaluate(async ([set, moments, [width, height]]) => {
    const { loadInside } = await import('/inside/stage.js');
    const canvas = (scale) =>
      Object.assign(document.createElement('canvas'), { width: width * scale, height: height * scale });
    // Drawn larger and made smaller, so that thin lines are smooth
    const large = canvas(1.5), small = canvas(1), context = small.getContext('2d'), stage = await loadInside(large);
    context.imageSmoothingQuality = 'high';
    const urls = moments.map((p) => {
      stage.draw({ p, layout: set });
      context.drawImage(large, 0, 0, width, height);
      return small.toDataURL('image/png');
    });
    stage.dispose();
    return urls;
  }, [layout, times, size]);
  pictures.forEach((url, i) => fs.writeFileSync(work(`${name}-${i + 1}.png`), bytesOf(url)));
}

const STEPS = {
  draw: () => withPage(async (page) => {
    for (const [form, scene] of Object.entries(SCENES)) await drawAt(page, `decide-${form}`, CUES.hold, scene);
    for (const [form, seed] of Object.entries(SEEDS)) await drawAt(page, `scene-${form}`, STARTS, seed);
  }),
  async encode() {
    for (const scene of [1, 2, 3]) {
      for (const [form, { widths, quality: [avif, webp] }] of Object.entries(SCENES)) {
        const name = `decide-${form}-${scene}`, image = sharp(work(`${name}.png`)).removeAlpha();
        const resized = (width) => image.clone().resize(width), narrower = widths[1];
        await Promise.all(widths.map((width) => save(`${name}-${width}.avif`, resized(width), avif)));
        await save(`${name}-${narrower}.webp`, resized(narrower), webp);
      }
      for (const [form, { width }] of Object.entries(SEEDS)) {
        await saveSeed(`scene-${scene}-${form}`, sharp(work(`scene-${form}-${scene}.png`)).removeAlpha(), width, 50);
      }
    }
  },
};

const [step = 'all'] = process.argv.slice(2), steps = step === 'all' ? ['draw', 'encode'] : [step];
if (!STEPS[steps[0]]) throw new Error('usage: make.mjs [STEP]');
for (const name of steps) await STEPS[name]();
