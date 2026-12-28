// The film of the home page: loads it for this window, and gives it to the player.
import { FINE, FULL, SMALL } from './line.js';
import { createPhotoWay } from './photo-way.js';
import { PICTURE } from './plan.js';
import { createPlayer } from './player.js';
import { createReel, canPlay } from './reel.js';
import { createRemote } from './remote.js';
import { createScreen } from './screen.js';

const INDEXES = import.meta.glob('./reel/{pc,phone}.json', { query: '?url&no-inline', import: 'default', eager: true });
const FILES = { pc: () => import('./files-pc.js'), phone: () => import('./files-phone.js') };
const PAINTS = import.meta.glob('./paints/*.bin', { query: '?url&no-inline', import: 'default', eager: true });
const TALL = matchMedia('(max-aspect-ratio: 17/20)');
/**
 * The host of the pictures of the way, which is made for many large files and has them by the names of the build
 * (reel/source.json). Copies of the page elsewhere take them from where they are themselves (head.js).
 */
const MEDIA = window.ngxHome.media ?? '';
const formOf = () => (TALL.matches ? 'phone' : 'pc');
const isShown = () => 'film' in document.documentElement.dataset;

/** The sharp pictures of a form, by the time in their name: pc-02850.avif is for 28.5, and pc-02850-large.avif for a window with more pixels */
function stillsOf(files) {
  const stills = new Map();
  for (const [path, url] of Object.entries(files)) {
    const [, time, isLarge] = /-(\d+)(-large)?\.avif$/.exec(path) ?? [];
    if (time) stills.set(time, { time: time / 100, ...stills.get(time), [isLarge ? 'large' : 'url']: url });
  }
  return [...stills.values()].sort((a, b) => a.time - b.time);
}

let isAway = !MEDIA, silentSince = null; // since when that host has owed an answer
/** A file of the way, from that host. When it does not answer, this file and the next ones come from the host of the page. */
async function bringFile(url, options) {
  if (!isAway) {
    silentSince ??= performance.now();
    const late = new Promise((_, stop) => { setTimeout(stop, silentSince + 2500 - performance.now(), new Error('no answer')); });
    try {
      const answer = await Promise.race([fetch(MEDIA + url, options), late]);
      silentSince = null;
      if (answer.ok) return answer;
    } catch (error) {
      if (options.signal.aborted) throw error; // The reader has gone elsewhere.
    }
  }
  const answer = await fetch(url, options); // Without a line, this one fails as well, and the next file asks that host again.
  isAway = true;
  return answer;
}

/** The index of a form. The page has asked for the one of its first window (head.js). */
async function indexOf(form) {
  const early = window.ngxHome.index;
  window.ngxHome.index = null; // An answer can be read once.
  return (early?.form === form && await early.answer) || fetch(INDEXES[`./reel/${form}.json`]);
}

const KINDS = ['small', 'full', 'fine'];
/**
 * The film of a form, in the first of its codecs that this browser can play, or in one that costs the device less, and
 * in the sizes that it can play. The index is { times, runs: [the first picture of each], moves: [for each picture its
 * matrix to the next one], codecs: { NAME: [small, full, fine] } }. A codec can have the first of them only, and a size
 * some of the runs only: the pictures of the others have 0 bytes in it.
 */
async function filmOf(form) {
  const [answer, files] = await Promise.all([indexOf(form), FILES[form]()]);
  if (!answer.ok) throw new Error(`${answer.status} for the index of the film`);
  const { times, runs, moves, codecs } = await answer.json();
  let best = null;
  for (const [name, all] of Object.entries(codecs)) {
    const kinds = [...all];
    while (kinds.length && !(await canPlay(kinds.at(-1)))) kinds.pop();
    if (!kinds.length) continue;
    const isEasy = await isEasyToPlay(kinds.at(-1));
    if (!best || (isEasy && !best.isEasy)) best = { name, kinds, isEasy };
  }
  if (!best) return null;
  const urlOf = (kind, n) => files.runs[`./reel/${form}-${best.name}-${kind}-${String(n).padStart(2, '0')}.bin`];
  const indexes = best.kinds.map(({ sizes, ...about }, i) => ({
    ...about, times,
    runs: runs.map((first, n) => ({ first, sizes: sizes.slice(first, runs[n + 1]), url: urlOf(KINDS[i], n) })),
  }));
  return { indexes, moves, stills: stillsOf(files.stills), signs: files.signs };
}
/** The device has a part for this codec, which saves its battery. */
async function isEasyToPlay({ codec, width, height }) {
  try {
    const video = { contentType: `video/mp4; codecs="${codec}"`, width, height, bitrate: 3e6, framerate: 30 };
    return (await navigator.mediaCapabilities.decodingInfo({ type: 'file', video })).powerEfficient;
  } catch {
    return false;
  }
}

/** How fast the line is as far as one knows: by the largest file so far, in bytes per ms, or by what the browser says */
function guessRate() {
  const largest = performance.getEntriesByType('resource').filter(({ transferSize }) => transferSize > 30000)
    .sort((a, b) => b.encodedBodySize - a.encodedBodySize)[0];
  if (largest) return largest.encodedBodySize / Math.max(1, largest.responseEnd - largest.responseStart);
  return (navigator.connection?.downlink ?? 0) * 125;
}
/** The largest size that a slow line, as the browser has seen it, and a device with little memory get */
const largestHere = () => (/2g|3g/.test(navigator.connection?.effectiveType) ? SMALL : navigator.deviceMemory < 4 ? FULL : FINE);
const LARGER = 1.25; // A picture may be shown so much larger than it is.
const LARGE = 1500;  // From so many pixels on, the larger ones of the sharp pictures come.
const WHOLE = 1.1;   // A picture that is shown so much larger than it is has all that one sees.

/**
 * `windowHeight` gives the height of the window with the bars of a phone's browser. While `isTurning()`, the page has not
 * yet been told that it has another window. `onFail` is told why there is no film.
 */
export function createFilm({ windowHeight, isTurning, onFail }) {
  const stage = document.querySelector('.stage'), canvas = stage.querySelector('.screen'), photo = createPhotoWay(stage.querySelector('.photo'), formOf);
  const remote = createRemote(document.querySelector('.rounds'), document.querySelector('.home-header .pill'));
  const player = createPlayer({
    canvas, photo, remote, windowHeight, isTurning, formOf,
    parts: [...document.querySelectorAll('.home [data-words]')], shade: stage.querySelector('.shade-words'),
  });
  remote.onRun = () => {
    load();
    if (isShown()) player.toggle(); // Without a graphics processor, the page has just left it.
  };
  remote.onTop = () => { player.stop(); player.goTo(0); };

  let screen = null, making = null, form = null, reel = null, scheme = null; // `making` is the promise of the screen
  /** The pixels of the screen along the height of a picture of this form that covers the stage */
  const pixelsFor = (form) => Math.max(canvas.clientHeight, canvas.clientWidth / PICTURE[form].shape) * devicePixelRatio;
  /** The smallest size that has enough of them, from the full one on: the small pictures are for a slow line, and one sees what they have lost. */
  function sizeFor(form, indexes) {
    const enough = indexes.findIndex(({ height }) => height * LARGER >= pixelsFor(form));
    return Math.min(largestHere(), indexes.length, Math.max(FULL, enough < 0 ? indexes.length : enough + 1));
  }
  /** The colors of a paint as a table, or null for the paint of the pictures. Throws when it does not come. */
  async function tableOf(name) {
    const url = PAINTS[`./paints/${name}.bin`];
    if (!url) return null;
    const answer = await fetch(url);
    if (!answer.ok) throw new Error(`${answer.status} for a paint`);
    return new Uint8Array(await answer.arrayBuffer());
  }
  async function paint(name) {
    scheme = name;
    const table = await tableOf(name).catch(() => undefined);
    if (table === undefined || scheme !== name || !screen) return; // The film keeps the paint that it has.
    screen.paint(table);
    player.wake();
  }
  let sheet = null; // the room of the small pictures of all parts
  /** They come in one file, after the first picture of the way. */
  async function bringSigns(url, own) {
    try {
      const answer = await fetch(url, { priority: 'low' });
      if (!answer.ok) return;
      const picture = await createImageBitmap(await answer.blob());
      if (reel === own) { // The window has not got another form in the meantime.
        screen.take(sheet ??= screen.room(), picture);
        player.sign(sheet);
      }
      picture.close();
    } catch { /* The film goes on without them. */ }
  }
  async function load() {
    const wanted = formOf();
    if (form === wanted) return;
    form = wanted;
    try {
      const [made, found] = await Promise.all([making ??= createScreen(canvas), filmOf(wanted)]);
      screen = made;
      if (form !== wanted) return;
      if (!found) throw new Error('the browser cannot take the film apart');
      reel?.close();
      let isFirst = true;
      const onPicture = () => {
        if (isFirst) bringSigns(found.signs, reel);
        isFirst = false;
        player.wake();
      };
      reel = createReel(found.indexes, screen, { load: bringFile, guess: guessRate(), most: () => sizeFor(wanted, found.indexes), isShown, onPicture, onError: (error) => onFail(error.message) });
      player.give({ reel, screen, stills: found.stills, moves: found.moves, form: wanted, isLarge: () => pixelsFor(wanted) > LARGE,
        // This window gets fine pictures at this time, and they have the pixels of its screen.
        isWhole: (time) => sizeFor(wanted, found.indexes) === FINE && found.indexes[FINE - 1].height * WHOLE >= pixelsFor(wanted) && reel.hasFine(reel.placeOf(time)) });
      if (scheme) paint(scheme);
    } catch (error) {
      if (form === wanted) onFail(error.message);
    }
  }
  canvas.addEventListener('webglcontextlost', () => onFail('the graphics processor has gone'));

  const widthNow = () => document.documentElement.clientWidth; // also when a reader has zoomed in
  // The bars of the browser on a phone and on a tablet come and go while the reader scrolls. The window without them, of
  // which the stage has the height (100lvh), and the one with them stay the same: nothing follows them, or the page would
  // go back under the finger. A bar that stays, such as that of the tabs, changes them.
  const sizeNow = () => `${widthNow()} ${stage.clientHeight} ${windowHeight()}`;
  let size = sizeNow();
  addEventListener('resize', () => {
    if (sizeNow() === size) return;
    size = sizeNow();
    if (!isShown()) return;
    if (form && form !== formOf()) load();
    player.fit();
  });
  return { player, load, paint };
}
