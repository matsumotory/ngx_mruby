// The film of the home page: loads it for this window, and gives it to the player.
import { bringFile } from './host.js';
import { FINE, FULL, SMALL } from './line.js';
import { readMachine } from './machine.js';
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
const formOf = () => (TALL.matches ? 'phone' : 'pc');
const isShown = () => 'film' in document.documentElement.dataset;

/** The index of a form. The page has asked for the one of its first window (head.js). */
async function indexOf(form) {
  const early = window.ngxHome.index;
  window.ngxHome.index = null; // An answer can be read once.
  return (early?.form === form && await early.answer) || fetch(INDEXES[`./reel/${form}.json`]);
}

const KINDS = ['small', 'full', 'fine'];
/**
 * The film of a form. Its index is { times, machine: the bytes of its file, runs: [the first picture of each], codecs:
 * { NAME: [small, full, fine] } }. A codec can have the first of these sizes only. `signal` tells when nobody needs it any more.
 */
async function filmOf(form, signal) {
  const [answer, files] = await Promise.all([indexOf(form), FILES[form]()]);
  if (!answer.ok) throw new Error(`${answer.status} for the index of the film`);
  const { times, machine: bytes, runs, codecs } = await answer.json();
  const [machine, best] = await Promise.all([bringMachine(files.runs[`./reel/${form}-machine.bin`], bytes, signal), bestOf(codecs)]);
  if (!best) return null;
  const urlOf = (kind, n) => files.runs[`./reel/${form}-${best.name}-${kind}-${String(n).padStart(2, '0')}.bin`];
  const indexes = best.kinds.map(({ sizes, ...about }, i) => ({
    ...about, times,
    runs: runs.map((first, n) => ({ first, sizes: sizes.slice(first, runs[n + 1]), url: urlOf(KINDS[i], n) })),
  }));
  return { indexes, signs: files.signs, machine, bytes };
}
/** The first of the codecs that this browser can play, or one that costs the device less, in the sizes that it can play */
async function bestOf(codecs) {
  let best = null;
  for (const [name, all] of Object.entries(codecs)) {
    const kinds = [...all];
    while (kinds.length && !(await canPlay(kinds.at(-1)))) kinds.pop();
    if (!kinds.length) continue;
    const isEasy = await isEasyToPlay(kinds.at(-1));
    if (!best || (isEasy && !best.isEasy)) best = { name, kinds, isEasy };
  }
  return best;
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

/** The shape of the machine, and where its parts are */
async function bringMachine(url, bytes, signal) {
  const answer = await bringFile(url, { signal, priority: 'high' }, bytes);
  if (!answer.ok) throw new Error(`${answer.status} for the machine`);
  return readMachine(answer);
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

/**
 * `windowHeight` gives the height of the window with the bars of a phone's browser. While `isTurning()`, the page has not
 * yet been told that it has another window. `onFail` is told why there is no film. While `isHeldBack()`, the first screen
 * waits for all pictures, and `onShare` gets the share of them that is there.
 */
export function createFilm({ windowHeight, isTurning, isHeldBack, onShare, onFail }) {
  const stage = document.querySelector('.stage'), canvas = stage.querySelector('.screen'), photo = createPhotoWay(stage.querySelector('.photo'), formOf);
  const remote = createRemote(document.querySelector('.rounds'));
  const player = createPlayer({
    canvas, photo, remote, windowHeight, isTurning, formOf,
    parts: [...document.querySelectorAll('.home [data-words]')], shade: stage.querySelector('.shade-words'),
  });
  remote.onRun = (isFirst) => {
    // The run begins when all pictures are there (page.js), and once for a press: its click may come after that.
    if (isHeldBack() || (isFirst && 'wanted' in document.documentElement.dataset)) return;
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
  let latest = null; // what the window of now needs: one that is turned there and back asks twice for the same form
  async function load() {
    const wanted = formOf();
    if (form === wanted) return;
    form = wanted;
    const need = latest = new AbortController(), isLatest = () => latest === need; // of the machine: there is none where nothing can draw it
    try {
      making ??= createScreen(canvas);
      making.catch(() => need.abort());
      const [made, found] = await Promise.all([making, filmOf(wanted, need.signal)]);
      screen = made;
      if (!isLatest()) return;
      if (!found) throw new Error('the browser cannot take the film apart');
      reel?.close();
      screen.machine(found.machine);
      let isFirst = true;
      const onPicture = () => {
        if (isFirst) bringSigns(found.signs, reel);
        isFirst = false;
        player.wake();
      };
      reel = createReel(found.indexes, screen, { load: bringFile, guess: guessRate(), most: () => sizeFor(wanted, found.indexes), isShown, onPicture, onError: (error) => onFail(error.message) });
      player.give({ reel, screen, form: wanted, bytes: found.bytes });
      if (scheme) paint(scheme);
      const own = reel, isOurs = () => reel === own && isLatest(); // and not that of a window which has been turned meanwhile
      if (isHeldBack()) await own.bringAll(sizeFor(wanted, found.indexes), (share) => { if (isOurs()) onShare(share); });
      if (isOurs()) onShare(1);
    } catch (error) {
      if (isLatest()) onFail(error.message);
    }
  }
  canvas.addEventListener('webglcontextlost', () => onFail('the graphics processor has gone'));

  const widthNow = () => document.documentElement.clientWidth; // also when a reader has zoomed in
  // The bars of the browser on a phone and on a tablet come and go while the reader scrolls. The window without them, of
  // which the stage has the height (100lvh), and the one with them stay the same: nothing follows them, or the page would
  // go back under the finger. A bar that stays, such as that of the tabs, changes them.
  const sizeNow = () => `${formOf()} ${widthNow()} ${stage.clientHeight} ${windowHeight()}`;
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
