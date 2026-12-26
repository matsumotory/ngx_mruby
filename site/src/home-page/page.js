// The home pages before the reader goes down: the paints, the press on the
// engine, the button that stops the motion, and the way in which the page is
// laid out. What moves with the scroll position (descent/) and what is drawn
// (engine/, inside/) is loaded when the reader starts to go down or presses
// the engine, and a page of pictures never loads it.
import './copy.js';
import { photo } from './photo.js';

const root = document.documentElement, { dataset } = root, home = window.ngxHome;
const frame = document.querySelector('.frame'), halt = document.querySelector('.halt');
const schemes = document.querySelector('.schemes');
const isCalm = matchMedia('(prefers-reduced-motion: reduce)');
const isMoving = () => 'moving' in dataset;

// ---- Whether anything can be drawn ----

/** Why the page stays one of pictures, or nothing */
function reasonForPictures() {
  if (isCalm.matches) return 'the reader wants less motion';
  if (navigator.connection?.saveData) return 'the reader saves data';
  const gl = document.createElement('canvas').getContext('webgl2', { failIfMajorPerformanceCaveat: true });
  if (!gl) return 'there is no WebGL 2';
  // Chromium and Safari tell the name of the processor through an extension
  // only, and Firefox warns where a page asks for that extension.
  const name = gl.getParameter(gl.RENDERER);
  const names = /^webkit/i.test(name) && gl.getExtension('WEBGL_debug_renderer_info');
  const renderer = names ? gl.getParameter(names.UNMASKED_RENDERER_WEBGL) : name;
  gl.getExtension('WEBGL_lose_context')?.loseContext();
  // Without a graphics processor, one picture can take more than a minute.
  const isImitated = /swiftshader|llvmpipe|softpipe|swrast|lavapipe|basic render|software/i.test(renderer);
  return isImitated && `the processor imitates a graphics processor (${renderer})`;
}
/** The finished pictures below each other, instead of the moving page */
function showPictures() {
  delete dataset.moving;
  photo.settle();
  home.showStills();
}
let hasPicturesOnly = false; // from now on, whatever the window is
function stayWithPictures(reason) {
  if (hasPicturesOnly) return;
  hasPicturesOnly = true;
  console.info(`The page shows its pictures only: ${reason}.`);
  if (isMoving()) showPictures();
}

// ---- The way down ----

let descent; // a promise of the program
/** Loads what moves with the scroll position. */
function goDown() {
  descent ??= import('./descent/index.js')
    .then(({ createDescent }) => createDescent({ showPictures, stayWithPictures }))
    .catch((error) => stayWithPictures(`the moving part does not work here (${error.message})`));
  return descent;
}
const onScroll = () => {
  if (!isMoving()) seen = look();
  else if (scrollY > 8) goDown();
};
addEventListener('scroll', onScroll, { passive: true });
// The first sign of the reader comes before the page scrolls.
for (const sign of ['wheel', 'touchmove']) {
  addEventListener(sign, () => { if (isMoving()) goDown(); }, { passive: true, once: true });
}
addEventListener('keydown', ({ key, target }) => {
  if (isMoving() && ['ArrowDown', 'PageDown', 'End', ' '].includes(key) && !target.closest?.('button, input')) goDown();
});

// The keyboard can reach a scene before the page has scrolled. The program goes there when it is loaded.
for (const scene of document.querySelectorAll('.scene')) {
  scene.addEventListener('focusin', () => { if (isMoving()) goDown(); });
}

// ---- The layout ----

// On a page of pictures: which part is in the middle of the window, and how
// far the middle is in it. When the window changes, the reader stays there.
const parts = [document.querySelector('.see'), ...document.querySelectorAll('.scene'), document.querySelector('.hand')];
function look() {
  const middle = innerHeight / 2, boxes = parts.map((part) => part.getBoundingClientRect());
  let i = boxes.findIndex(({ bottom }) => bottom > middle);
  if (i < 0) i = parts.length - 1;
  return [i, (middle - boxes[i].top) / boxes[i].height];
}
let seen = [0, 0], width = innerWidth;
addEventListener('resize', async () => {
  const wasLow = 'low' in dataset, isTurned = innerWidth !== width;
  width = innerWidth;
  if (home.markLow() !== wasLow) { // another form of the photograph
    photo.finish();
    photo.change(dataset.scheme, { isAgain: true });
  }
  const moves = !hasPicturesOnly && home.isHigh();
  if (moves !== isMoving()) (await goDown())?.arrange(moves, seen);
  else if (!moves && isTurned && scrollY > 0) {
    const [i, share] = seen, { top, height } = parts[i].getBoundingClientRect();
    scrollTo({ top: Math.round(scrollY + top + share * height - innerHeight / 2), behavior: 'instant' });
  }
});

// ---- What can be pressed ----

schemes.addEventListener('change', async ({ target }) => {
  dataset.scheme = target.value;
  // The drawn engine paints itself, if it is on the screen.
  if ((await descent)?.paint()) return;
  photo.finish();
  photo.change(dataset.scheme, { isPassing: isMoving() && !('still' in dataset) });
});
// A browser may keep the choice of an earlier visit.
const chosen = schemes.querySelector(':checked').value;
if (chosen !== dataset.scheme) {
  dataset.scheme = chosen;
  photo.finish();
  photo.change(chosen);
}

/** Stops the motion, or allows it again. */
async function stop(value) {
  if (value === 'still' in dataset) return;
  root.toggleAttribute('data-still', value);
  halt.setAttribute('aria-label', halt.dataset[value ? 'start' : 'stop']);
  if (value) photo.finish();
  (await descent)?.stop(value);
}
halt.addEventListener('click', () => stop(!('still' in dataset)));
isCalm.addEventListener('change', ({ matches }) => { if (matches) stop(true); });

// A press runs the engine once. Until it is drawn, its ruby answers.
frame.addEventListener('click', async () => {
  if (!isMoving() || 'still' in dataset) return;
  const isFirst = !descent;
  if (isFirst) {
    photo.hurry(3);
    photo.flash();
  }
  (await goDown())?.press({ isAnswered: isFirst });
});

home.isStarted = true;
const reason = reasonForPictures();
if (reason) stayWithPictures(reason);
if (isMoving()) home.showLayers();
else home.showStills();
// The browser may have gone back to where the reader was.
if (isMoving() && scrollY > 8) photo.finish();
onScroll();
