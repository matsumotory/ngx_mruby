// The rendered pictures of the home pages (src/home-page/stills/).
//
// A picture and the drawn engine take each other's place, so both have to
// come from the same shapes, decals, paints and cameras. `engineNumber` gives
// one number for all of them. The program that renders the pictures writes it
// to stills/source.json, and check-home.mjs compares it with the engine of
// today. A change of the code that changes none of them keeps the number.
//
// `loadPictures` is for the programs that take photographs of a page.
import { createHash } from 'node:crypto';

const read = (name) => import(new URL(`../../src/home-page/engine/${name}`, import.meta.url));
const bytes = ({ buffer, byteOffset, byteLength }) => new Uint8Array(buffer, byteOffset, byteLength);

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
 * missing in the next photograph of WebKit. Gives the number of pictures.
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
  return pictures.count();
}

export async function engineNumber() {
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
  const hash = createHash('sha256');
  for (const part of [body.vertices, body.indices, bank.vertices, bank.indices, partMatrices({})]) hash.update(bytes(part));
  hash.update(JSON.stringify([RUBY, facets(), decals, SCHEMES, compose(1920, 900), compose(402, 940)]));
  return hash.digest('hex');
}
