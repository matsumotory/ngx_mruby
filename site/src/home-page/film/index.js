// The film of the home page: loads it for this window, and gives it to the player.
import { createPhotoWay } from './photo-way.js';
import { createPlayer } from './player.js';
import { createReel, canPlay } from './reel.js';
import { createRemote } from './remote.js';
import { createScreen } from './screen.js';

const INDEXES = import.meta.glob('./reel/*.json', { query: '?url&no-inline', import: 'default', eager: true });
const FILES = { pc: () => import('./files-pc.js'), phone: () => import('./files-phone.js') };
const PAINTS = import.meta.glob('./paints/*.bin', { query: '?url&no-inline', import: 'default', eager: true });
const TALL = matchMedia('(max-aspect-ratio: 17/20)');
const formOf = () => (TALL.matches ? 'phone' : 'pc');
const isShown = () => 'film' in document.documentElement.dataset;

/** The sharp pictures of a form, by the time in their name: pc-02850.avif is for 28.5 */
const stillsOf = (files) => Object.entries(files).flatMap(([path, url]) => {
  const found = /-(\d+)\.avif$/.exec(path);
  return found ? [{ time: found[1] / 100, url }] : [];
}).sort((a, b) => a.time - b.time);

/** The index of a form. The page has asked for the one of its first window (head.js). */
async function indexOf(form) {
  const early = window.ngxHome.index;
  window.ngxHome.index = null; // An answer can be read once.
  return (early?.form === form && await early.answer) || fetch(INDEXES[`./reel/${form}.json`]);
}

/**
 * The film of a form, small and full, in the first of its codecs that this browser can play, or in one that costs the
 * device less. The index is { times, runs: [the first picture of each], moves: [for each picture its matrix to the next
 * one], codecs: { NAME: [small, full] } }. A codec can have the small one only.
 */
async function filmOf(form) {
  const [answer, files] = await Promise.all([indexOf(form), FILES[form]()]);
  if (!answer.ok) throw new Error(`${answer.status} for the index of the film`);
  const { times, runs, moves, codecs } = await answer.json();
  let best = null;
  for (const [name, kinds] of Object.entries(codecs)) {
    if (!(await canPlay(kinds.at(-1)))) continue;
    const isEasy = await isEasyToPlay(kinds.at(-1));
    if (!best || (isEasy && !best.isEasy)) best = { name, kinds, isEasy };
  }
  if (!best) return null;
  const urlOf = (kind, n) => files.runs[`./reel/${form}-${best.name}-${kind}-${String(n).padStart(2, '0')}.bin`];
  const indexes = best.kinds.map(({ sizes, ...about }, i) => ({
    ...about, times,
    runs: runs.map((first, n) => ({ first, sizes: sizes.slice(first, runs[n + 1]), url: urlOf(['small', 'full'][i], n) })),
  }));
  return { indexes: [indexes[0], indexes.at(-1)], hasSmallOnly: indexes.length < 2, moves, stills: stillsOf(files.stills) };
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
/** On a line of a mobile network, or on a small device, the small pictures are enough: the film is sharp where it rests. */
const isThrifty = () => navigator.connection?.type === 'cellular' || /2g|3g/.test(navigator.connection?.effectiveType) || navigator.deviceMemory < 3;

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

  let screen = null, form = null, reel = null, scheme = null, most = 2;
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
  async function load() {
    const wanted = formOf();
    if (form === wanted) return;
    form = wanted;
    try {
      screen ??= createScreen(canvas);
      const found = await filmOf(wanted);
      if (form !== wanted) return;
      if (!found) throw new Error('the browser cannot take the film apart');
      reel?.close();
      reel = createReel(found.indexes, screen, {
        guess: guessRate(), isThrifty: found.hasSmallOnly || isThrifty(), isShown, onPicture: () => player.wake(), onError: (error) => onFail(error.message),
      });
      screen.resize(most);
      player.give({ reel, screen, stills: found.stills, moves: found.moves, form: wanted, most });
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
