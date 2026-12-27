// The rendered pictures of the home pages (src/home-page/stills/).
//
// A picture and the drawn engine take each other's place, so both have to
// come from the same shapes, decals, paints and cameras. `engineMark` gives a
// short mark for all of them. The program that renders the pictures writes it
// to stills/source.json, and check-home.mjs compares it with the engine of
// today. A change of the code that changes none of them keeps the mark.
//
// `loadPictures` is for the programs that take photographs of a page.
import { createHash } from 'node:crypto';

const read = (name) => import(new URL(`../../src/home-page/engine/${name}`, import.meta.url));

// The greatest difference of two sums of the same engine. arm64 and x86-64 give
// sums that are 0.00000000002 apart, and the last digit of a paint moves one of
// them by more than this.
const TOLERANCE = 0.00001;

/** A canvas that draws nothing and writes down what is asked of it */
function paper(log) {
  const canvas = { width: 0, height: 0 };
  const context = new Proxy({ canvas }, {
    get: (own, name) => own[name] ?? ((...values) => { log.push([name, ...values]); }),
    has: () => true,
    set(own, name, value) {
      own[name] = value;
      log.push([name, value]);
      return true;
    },
  });
  canvas.getContext = () => context;
  return canvas;
}

/**
 * Loads every picture of a home page that is open in a browser, also those
 * that load when a reader comes near them, and waits for the end of the
 * lights of the first act. A picture that is not decoded "sync" may be
 * missing in the next photograph of WebKit. Gives the number of acts and scenes
 * with a picture: in a tall window, the cover has a second one for its lower end.
 */
export async function loadPictures(page) {
  await page.waitForFunction(() => {
    const { dataset } = document.documentElement;
    return !('moving' in dataset) || dataset.lights === 'done';
  });
  const pictures = page.locator('.home :is(.photo .lit, .scene-still, .cover) img:visible');
  await pictures.evaluateAll((images) => Promise.all(images.map((image) => {
    Object.assign(image, { loading: 'eager', decoding: 'sync' });
    return image.decode();
  })));
  return page.locator('.home :is(.photo .lit, .scene-still, .cover picture:not(.foot)) img:visible').count();
}

/**
 * The mark of the engine: `kind` is a hash of its words, its triangles and how
 * many numbers it has, and `sums` are weighted sums of all these numbers.
 * Processors give another last digit to a sine or a power, so a hash of the
 * numbers would be another one on each of them.
 */
export async function engineMark() {
  const [{ RUBY, buildEngine, partMatrices }, { drawDecals }, { facets }, { SCHEMES }, { compose }] = await Promise.all(
    ['engine.js', 'decals.js', 'ruby.js', 'paint.js', 'camera.js'].map(read),
  );
  const { body, bank } = buildEngine(), decals = [], before = globalThis.document;
  globalThis.document = { createElement: () => paper(decals) };
  try {
    drawDecals();
  } finally {
    globalThis.document = before;
  }
  const hash = createHash('sha256'), sums = new Array(8).fill(0);
  let seed = 1, count = 0;
  const add = (number) => {
    count++;
    for (let i = 0; i < sums.length; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) | 0; // -2^31 to 2^31
      sums[i] += number * (seed / 2 ** 31);
    }
  };
  // Every number goes into the sums, and the place of it and everything else into the hash.
  const walk = (value) => {
    if (typeof value === 'number') {
      add(value);
      hash.update('#');
    } else if (value && typeof value === 'object') {
      hash.update(`${Array.isArray(value) ? '[' : '{'}${Object.keys(value).length}`);
      for (const [key, part] of Object.entries(value)) {
        if (!Array.isArray(value)) hash.update(`${key}:`);
        walk(part);
      }
    } else hash.update(JSON.stringify(value) ?? 'undefined');
  };
  for (const { vertices, indices } of [body, bank]) {
    vertices.forEach(add);
    hash.update(Uint32Array.from(indices));
  }
  partMatrices({}).forEach(add);
  walk([RUBY, facets(), decals, SCHEMES, compose(1920, 900), compose(402, 940)]);
  hash.update(String(count));
  return { kind: hash.digest('hex'), sums: sums.map((sum) => Number(sum.toFixed(7))) };
}

/** Whether two marks are those of the same engine, on whatever processor each was made */
export const isSameEngine = (a, b) => a?.kind === b?.kind
  && a.sums?.length === b.sums?.length && a.sums.every((sum, i) => Math.abs(sum - b.sums[i]) < TOLERANCE);
