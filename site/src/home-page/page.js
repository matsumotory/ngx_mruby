// The home pages: the paints, and whether the page is a film or its parts
// stand below each other. The film (film/) is loaded when the lights of the
// first screen are on or the reader starts to go down, and a page of parts
// never loads it.
import './ask.js';
import { photo } from './photo.js';

const { dataset } = document.documentElement, home = window.ngxHome;
const schemes = document.querySelector('.schemes'), parts = [...document.querySelectorAll('.part')];
const isCalm = matchMedia('(prefers-reduced-motion: reduce)');
const isFilm = () => 'film' in dataset;

// ---- Whether the film can be shown ----

/** Why it cannot, or nothing. The film itself finds out about the graphics processor (film/screen.js): that takes time. */
function reasonAgainst() {
  if (isCalm.matches) return 'the reader wants less motion';
  if (navigator.connection?.saveData) return 'the reader saves data';
  if (!('VideoDecoder' in window)) return 'the browser cannot take a film apart';
  return null;
}
let hasPartsOnly = false; // from now on, whatever the window is
/** The parts below each other instead of the film */
function showParts() {
  film?.player.leave();
  const seen = look();
  delete dataset.film;
  photo.settle();
  home.showStills();
  goBack(seen);
}
function stayWithParts(reason) {
  if (hasPartsOnly) return;
  hasPartsOnly = true;
  console.info(`The page shows its pictures: ${reason}.`);
  if (isFilm()) showParts();
}

// ---- The film ----

let coming, film, windowHeight = 0; // with the bars of a phone's browser: measured once for each size of the window
addEventListener('resize', () => { windowHeight = 0; });
function start() {
  coming ??= import('./film/index.js').then(({ createFilm }) => {
    film = createFilm({ windowHeight: () => windowHeight ||= home.pixels('100svh'), onFail: stayWithParts });
    home.film = film.player;
    if (dataset.scheme !== schemes.querySelector('input').value) film.paint(dataset.scheme);
    return film;
  }).catch((error) => stayWithParts(`the film does not work here (${error.message})`));
  return coming;
}
/** The first pictures come while the reader looks at the first screen. */
async function prepare() {
  (await start())?.load();
}

// ---- The layout ----

/**
 * Which part the reader sees, and how far it is above the middle of the window. In the film it is a time: TIMES has a
 * good one of each part, and FROM the one at which it begins.
 */
const TIMES = [0, 28.2, 57.2, 86.4, 120], FROM = [0, 24, 48, 75, 108];
function look() {
  if (isFilm()) {
    const time = film?.player.goal ?? 0;
    return [FROM.findLastIndex((from) => time >= from), 0.5];
  }
  const middle = innerHeight / 2, boxes = parts.map((part) => part.getBoundingClientRect()), i = Math.max(0, boxes.findLastIndex(({ top }) => top <= middle));
  return [i, (middle - boxes[i].top) / boxes[i].height];
}
// Where the reader was before the window changes: afterwards, the parts have other heights at the same scroll position.
const widthNow = () => document.documentElement.clientWidth; // Safari's innerWidth is that of the part to which a reader has zoomed.
let last, width = widthNow();
addEventListener('scroll', () => { if (!isFilm() && widthNow() === width) last = look(); }, { passive: true });
function goBack([i, share]) {
  if (isFilm()) return film ? film.player.goTo(TIMES[i]) : scrollTo({ top: 0, behavior: 'instant' });
  const { top, height } = parts[i].getBoundingClientRect();
  if (i || scrollY) scrollTo({ top: Math.round(scrollY + top + share * height - innerHeight / 2), behavior: 'instant' });
}
addEventListener('resize', () => {
  const isOther = widthNow() !== width; // The bars of a phone's browser change the height only.
  width = widthNow();
  const wasLow = 'low' in dataset;
  if (home.markLow() !== wasLow) { // another form of the photograph
    photo.finish();
    photo.change(dataset.scheme, { isAgain: true });
  }
  if (isFilm() === (!hasPartsOnly && home.isHigh())) {
    if (isOther && last && !isFilm()) goBack(last);
    return;
  }
  if (isFilm()) return showParts();
  const seen = last ?? look();
  dataset.film = '';
  start().then(() => { film?.load(); film?.player.fit(); goBack(seen); });
});

// ---- The paints ----

schemes.addEventListener('change', ({ target }) => {
  dataset.scheme = target.value;
  photo.finish();
  photo.change(dataset.scheme, { isPassing: isFilm() });
  film?.paint(dataset.scheme);
});
// A browser may keep the choice of an earlier visit.
const chosen = schemes.querySelector(':checked').value;
if (chosen !== dataset.scheme) {
  dataset.scheme = chosen;
  photo.finish();
  photo.change(chosen);
}

// ---- The start ----

home.isStarted = true;
const isLate = !('homeScript' in dataset); // The page has given up waiting for this script (head.js).
dataset.homeScript = '';
const reason = isLate ? 'its script has come late' : reasonAgainst();
if (reason) stayWithParts(reason);
isCalm.addEventListener('change', ({ matches }) => { if (matches) stayWithParts('the reader wants less motion'); });
if (isFilm()) {
  // A link to the asks leads to the end of the film.
  if (location.hash === '#agent') start().then(() => film?.player.goTo(TIMES.at(-1)));
  // The browser may have gone back to where the reader was.
  if (scrollY > 8) photo.finish();
  start();
  const early = ['wheel', 'touchstart', 'keydown', 'scroll'], now = () => {
    for (const sign of early) removeEventListener(sign, now);
    clearTimeout(waiting);
    prepare();
  };
  const waiting = setTimeout(now, scrollY > 8 ? 0 : 3200);
  for (const sign of early) addEventListener(sign, now, { passive: true });
  document.querySelector('.watch').addEventListener('pointerenter', now, { once: true });
} else home.showStills();
