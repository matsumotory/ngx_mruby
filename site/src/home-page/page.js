// The home pages: the paints, and whether the page is a film or its parts
// stand below each other. The film (film/) is loaded when the photograph of the
// first screen is there or the reader starts to go down, and a page of parts
// never loads it.
import './ask.js';
import { photo } from './photo.js';

const { dataset } = document.documentElement, home = window.ngxHome;
const schemes = document.querySelector('.schemes'), parts = [...document.querySelectorAll('.part:not(.film-only)')];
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
let fall; // the light that runs down on the first screen
/** The parts below each other instead of the film */
function showParts(seen = isHeld() ? last : look()) {
  film?.player.leave();
  delete dataset.loading;
  fall?.cancel();
  delete dataset.film;
  photo.settle();
  home.showStills();
  goBack(seen);
}
function stayWithParts(reason) {
  if (hasPartsOnly) return;
  hasPartsOnly = true;
  home.reason = reason; // gauge.js
  console.info(`The page shows its pictures: ${reason}.`);
  if (isFilm()) showParts();
}

// ---- The film ----

let coming, film, windowHeight = 0; // with the bars of a phone's browser: measured once for each size of the window
addEventListener('resize', () => { windowHeight = 0; });
function start() {
  coming ??= import('./film/index.js').then(({ createFilm }) => {
    film = createFilm({ windowHeight: () => windowHeight ||= home.pixels('100svh'), isTurning, isHeldBack, onShare, onFail: stayWithParts });
    home.film = film.player;
    last ??= look(); // The browser may have gone back to where the reader was.
    if (dataset.scheme !== schemes.querySelector('input').value) film.paint(dataset.scheme);
    return film;
  }).catch((error) => stayWithParts(`the film does not work here (${error.message})`));
  return coming;
}
/** The first pictures come while the reader looks at the first screen. */
async function prepare() {
  (await start())?.load();
}

// ---- All pictures first ----

// The way opens when all of its pictures are there: none of them is late then, and nothing is loaded while it moves. Until
// then the light of the engine grows down to where the page goes on, and the button fills up with it (home.css).
const isHeldBack = () => dataset.loading === '';
const watch = document.querySelector('.watch'), stage = watch.closest('.stage');
const SOFT = 130, LEAVES = 900, LONGEST = 15000; // ms: how the light follows what has come, its last glow (home.css), and how long the reader waits at most
let there = 0, open; // the share of the pictures that have come
const opened = new Promise((after) => { open = after; });
function onShare(share) { there = Math.max(there, share); }
function hold() {
  let shown = 0, before = performance.now();
  setTimeout(onShare, Math.max(0, LONGEST - before), 1); // On such a line the pictures go on to come on the way.
  watch.setAttribute('aria-label', watch.dataset.waits);
  (function fill() {
    const now = performance.now();
    if (isHeldBack()) {
      shown = there === 1 && shown > 0.985 ? 1 : shown + (there - shown) * (1 - Math.exp((before - now) / SOFT));
      before = now;
      stage.style.setProperty('--loaded', shown.toFixed(3));
      stage.style.setProperty('--percent', Math.floor(100 * shown));
      if (shown < 1) return requestAnimationFrame(fill);
      dataset.loading = 'over';
      setTimeout(() => { delete dataset.loading; delete dataset.wanted; }, LEAVES);
    }
    watch.removeAttribute('aria-label');
    open();
    if ('wanted' in dataset) start().then(() => { if (isFilm() && !film?.player.isRunning) film?.player.toggle(); });
  })();
}
// For whoever loads the page again, or comes back to it (head.js)
addEventListener('pagehide', () => { try { sessionStorage.setItem('ngx-place', Math.round(scrollY)); } catch { /* The browser keeps nothing for the page. */ } });

// ---- The layout ----

/**
 * Which part the reader sees, how far it is above the middle of the window, and in the film its time. TIMES has a good
 * time of each part, and FROM the one at which it begins.
 */
const TIMES = [0, 42.8, 66.6, 86.4, 95.6, 120], FROM = [0, 21, 48, 75, 90, 108];
function look() {
  if (isFilm()) {
    const time = film?.player.place ?? 0;
    return [FROM.findLastIndex((from) => time >= from), 0.5, time];
  }
  const middle = innerHeight / 2, boxes = parts.map((part) => part.getBoundingClientRect()), i = Math.max(0, boxes.findLastIndex(({ top }) => top <= middle));
  return [i, (middle - boxes[i].top) / boxes[i].height];
}
// Where the reader was before the window changes: afterwards, the same scroll position is another place. When a phone is
// turned, Safari scrolls before it tells about it, and once more some 300 ms later. So the place is held for a while,
// until the reader does something.
const widthNow = () => document.documentElement.clientWidth; // Safari's innerWidth is that of the part to which a reader has zoomed.
const HOLD = 1000; // ms
let last, width = widthNow(), heldUntil = 0;
const isHeld = () => performance.now() < heldUntil;
/** The window is another one, and the page has not been told yet. A scrollbar that comes or goes is less. */
const isTurning = () => Math.abs(widthNow() - width) > 40;
addEventListener('scroll', () => {
  if (isTurning() || (isFilm() && !film)) return;
  if (isHeld() && !film?.player.isRunning) goBack(last);
  else last = look();
}, { passive: true });
for (const sign of ['wheel', 'touchstart', 'touchmove', 'pointerdown', 'keydown']) addEventListener(sign, () => { heldUntil = 0; }, { passive: true, capture: true });
function goBack([i, share, time = TIMES[i]]) {
  if (isFilm()) return film ? film.player.goTo(time) : scrollTo({ top: 0, behavior: 'instant' });
  const { top, height } = parts[i].getBoundingClientRect();
  if (i || scrollY) scrollTo({ top: Math.round(scrollY + top + share * height - innerHeight / 2), behavior: 'instant' });
}
/** The photograph has the form for this window. */
function fitPhotograph() {
  const wasLow = 'low' in dataset;
  if (home.markLow() === wasLow) return;
  photo.finish();
  photo.change(dataset.scheme, { isAgain: true });
}
addEventListener('resize', () => {
  const isOther = widthNow() !== width; // The bars of a phone's browser change the height only.
  width = widthNow();
  fitPhotograph();
  const isSame = isFilm() === (!hasPartsOnly && home.isHigh());
  if (isSame && !isOther) return;
  last ??= look();
  heldUntil = performance.now() + HOLD;
  if (isSame) return isFilm() || goBack(last); // The film stays where it is by itself (film/index.js).
  const seen = last;
  if (isFilm()) return showParts(seen);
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
fitPhotograph(); // Safari can give the window its size after the photograph has been chosen (lights.js), and before this script listens.
const isLate = !('homeScript' in dataset); // The page has given up waiting for this script (head.js).
dataset.homeScript = '';
const reason = isLate ? 'its script has come late' : reasonAgainst();
if (location.hash === '#gauge') import('./gauge.js');
if (location.hash === '#measure') import('./measure.js');
if (reason) stayWithParts(reason);
else if (isFilm() && !home.isHigh()) showParts(); // The window has got lower since the head was read.
isCalm.addEventListener('change', ({ matches }) => { if (matches) stayWithParts('the reader wants less motion'); });
if (isFilm()) {
  // A link to the asks leads to the end of the film.
  if (location.hash === '#agent') start().then(() => {
    film?.player.goTo(TIMES.at(-1));
    // The browser could not go there itself, because the words were not there yet.
    requestAnimationFrame(() => requestAnimationFrame(() => document.querySelector('#agent').focus({ preventScroll: true })));
  });
  // The browser may have gone back to where the reader was.
  if (scrollY > 8) photo.finish();
  if (isHeldBack()) hold();
  else open();
  start();
  const early = ['wheel', 'touchstart', 'keydown', 'scroll'], now = () => {
    for (const sign of early) removeEventListener(sign, now);
    prepare();
  };
  for (const sign of early) addEventListener(sign, now, { passive: true });
  document.querySelector('.watch').addEventListener('pointerenter', now, { once: true });
  // The photograph comes first. Its light has begun when the page gets busy with the film.
  if (scrollY > 8) now();
  else home.photograph.then(() => setTimeout(now, 120));
  // The way is open, and a light runs down out of the lens to the edge of the window: there the page goes on (home.css). It
  // comes again and again, until the reader does something: then it runs to the edge once more.
  Promise.all([home.photograph, opened]).then(() => {
    const light = document.querySelector('.fall .runs'), signs = ['wheel', 'touchstart', 'pointerdown', 'keydown', 'scroll'];
    if ('wanted' in dataset || scrollY > 8 || !isFilm() || !light.getClientRects().length) return;
    fall = light.animate(
      { transform: ['translateY(-100%)', 'translateY(45%)', 'translateY(45%)'], offset: [0, 0.8, 1], easing: ['cubic-bezier(0.5, 0, 0.4, 1)', 'linear'] },
      { delay: 700, duration: 2800, iterations: Infinity, fill: 'backwards' },
    );
    const end = () => {
      for (const sign of signs) removeEventListener(sign, end, true);
      fall.effect.updateTiming({ iterations: (fall.effect.getComputedTiming().currentIteration ?? 0) + 1 }); // It has none before it begins, and after it was taken away.
    };
    for (const sign of signs) addEventListener(sign, end, { passive: true, capture: true });
  });
} else {
  home.showStills();
  last ??= look();
}
