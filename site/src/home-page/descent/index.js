// The way down through the page. One number, the scroll position, gives
// everything that is seen: the way into the engine, the second act, and the
// cover that rises over it. The way back up shows the same pictures. Only
// the engine has a time of its own, for a press and a new paint
// (engine/director.js), and the reader's scrolling is never taken over.
//
// Everything of one frame is set in one place, draw(). In different frames,
// pictures that lie over each other would come apart.
//
// The photograph and the engine, or a small picture and the second act, never
// stand half transparent over each other for longer than they change places.
// Where something is not ready yet, the page shows one whole picture.
import { CUES } from '../inside/cues.js';
import { photo } from '../photo.js';
import { clearCover, lightCover, loadCover } from './cover.js';
import { clamp, mix, smooth } from './curves.js';
import { pace } from './pace.js';
import { path } from './path.js';
import { makePlan } from './plan.js';
import { measure, parts, place } from './places.js';
import { clearWords, setWords } from './words.js';

// The parts of the way in, as shares of it: the camera comes closer, the
// engine comes apart like in an exploded drawing, the petals open, and the
// reader goes through the ring. The lamps of the second engine come up while
// the title goes.
const CLOSER = [0.10, 0.64], APART = [0.08, 0.40], OPENS = [0.50, 0.84], THROUGH = [0.76, 1.06], SECOND = [0.15, 0.46];
const SWAP = 200;         // milliseconds in which the photograph and the engine change places (home.css)
const TAKES_OVER = 520;   // milliseconds in which the engine then comes to where the reader is
const DISSOLVES = 260;    // milliseconds in which one whole picture takes the place of another one
const PATIENCE = 400;     // milliseconds for which the second act may be a small blurred picture
const PRESS = 4000;       // milliseconds for which a press waits for the engine
const STILL_LENGTH = 1.2; // windows for the second act when the motion is stopped
const GROWS = 0.86;       // the size of the second act when it is first seen through the hole, in a wide window

const root = document.documentElement, { dataset } = root;
const isMoving = () => 'moving' in dataset;
const wait = (time) => new Promise((resolve) => setTimeout(resolve, time));
const idle = () => new Promise((resolve) => {
  if (window.requestIdleCallback) requestIdleCallback(resolve, { timeout: 900 });
  else setTimeout(resolve, 200);
});
const jump = (top) => scrollTo({ top: Math.round(top), behavior: 'instant' });

/**
 * Starts the way down. showPictures() and stayWithPictures(reason) of page.js
 * make the page one of pictures, for this window or for good.
 */
export function createDescent({ showPictures, stayWithPictures }) {
  let plan, isStill = 'still' in dataset;
  let engine = null, inside = null;     // the drawn parts, when they are ready
  let isEngineTried = false, isInsideLost = false, insideAt = -Infinity;
  // The engine has taken the place of the photograph: when, and where the ruby of that was, if it was on the way
  let isDrawn = false, swap = null;
  let pressedAt = -Infinity, resting = 0, request = 0, isLoading = false;
  let pointer = [0, 0], light = [0, 0]; // -1 to 1 from the middle; the lamps of the second act follow with some weight
  let alone = null, changedAt = -Infinity, board = '', missingSince = null;
  let state = { into: 0, p: 0, scene: 0, cover: 0, isStill };
  let here = [0, 0, isStill];           // the part of the page, the share of it, and whether the motion was stopped

  // ---- Where the reader is ----

  /** The way in, the second act, the rising cover, and the page after it */
  function placeAt(y) {
    const { decide, way, hand, windowHeight, end } = place;
    if (y < decide) return [0, y / decide, isStill];
    if (y < decide + way) return [1, (y - decide) / way, isStill];
    if (y < hand) return [2, (y - decide - way) / windowHeight, isStill];
    return [3, (y - hand) / Math.max(1, end - hand), isStill];
  }
  const sceneOf = (share, still) => (still ? Math.min(2, Math.floor(share * 3)) : plan.sceneAt(plan.timeAt(share)));
  /** The share of the second act at which a scene is seen best */
  const shareOf = (scene) => (isStill ? (scene + 0.5) / 3 : plan.shareAt(plan.hold[scene]));
  function topOf([part, share, wasStill]) {
    const { decide, way, hand, windowHeight, end } = place;
    if (part === 0) return share * decide;
    if (part === 1) return decide + (wasStill === isStill ? share : shareOf(sceneOf(share, wasStill))) * way;
    if (part === 2) return decide + way + share * windowHeight;
    return hand + share * Math.max(0, end - hand);
  }
  function read() {
    const { decide, way, hand, windowHeight } = place, share = (scrollY - decide) / way;
    const cover = clamp((scrollY - hand + windowHeight) / windowHeight), scene = sceneOf(clamp(share), isStill);
    const p = isStill ? plan.hold[scene] : plan.timeAt(clamp(share));
    here = placeAt(scrollY);
    state = { into: scrollY / decide, p, scene, cover, isStill };
  }

  // ---- Sizes ----

  function fit() {
    plan = makePlan(CUES, matchMedia('(max-aspect-ratio: 4/5)').matches ? 'tall' : 'wide');
    measure(isStill ? STILL_LENGTH : plan.length);
    engine?.fit();
    inside?.resize();
  }
  /**
   * After a change of the window or of the text, the reader stays at the same
   * moment. The bars of a phone's browser change no length, and move nothing.
   */
  function refit() {
    if (!isMoving()) return;
    const was = here, { decide, hand } = place;
    fit();
    const hasMoved = Math.abs(place.decide - decide) + Math.abs(place.hand - hand) > 2;
    if (scrollY > 0 && hasMoved && Math.abs(topOf(was) - scrollY) > 1) jump(topOf(was));
    ask();
  }

  // ---- One frame ----

  const ask = () => { if (!request && isMoving()) request = requestAnimationFrame(frame); };
  function frame(now) {
    request = 0;
    if (!isMoving()) return;
    try {
      draw(now);
    } catch (error) {
      leave();
      close();
      stayWithPictures(`it stopped on the way (${error.message})`);
    }
  }
  /**
   * From 0 to 1 after the engine has taken over on the way: at first it stands
   * closed where the photograph was, and then it comes to where the reader is.
   */
  const settled = (now) => (swap?.from && isDrawn ? smooth(SWAP * 0.8, SWAP * 0.8 + TAKES_OVER, now - swap.at) : 1);

  function draw(now) {
    read();
    const { into, p, scene, cover } = state, { width, height, isWide, ruby: [x, y] } = place;
    let isUnfinished = false, hasDrawn = false;
    light = light.map((value, i) => value + (pointer[i] - value) * (isStill ? 1 : 0.09));
    const isBehind = light.reduce((sum, value, i) => sum + Math.abs(pointer[i] - value), 0) > 0.003;
    if (into > 0.9 && isBehind) isUnfinished = true;

    let approach = smooth(...CLOSER, into), open = clamp((into - OPENS[0]) / (OPENS[1] - OPENS[0]));
    let through = smooth(...THROUGH, into);
    const hold = (share) => {
      open *= share;
      through *= share;
    };
    const isWaiting = isDrawn && !isStill && !inside; // for the second act
    if (through < 1) hold(settled(now));
    if (through < 1 && isDrawn && !isStill) {
      // The petals stay closed until the second act can be seen through them.
      const ready = inside ? smooth(0, TAKES_OVER, now - insideAt) : 0;
      if (ready < 1) hold(ready);
      if (ready < 1 && inside) isUnfinished = true;
    }
    if (isStill) { // The reader goes from one whole picture to the next.
      approach = open = 0;
      through = +(into > 0.62);
    }
    setWords(state, plan);

    // The way in ends where the second act has its ruby.
    if (pace.hasChanged) {
      pace.hasChanged = false;
      inside?.resize();
      engine?.resize();
    }
    const end = inside?.rubyAt(0) ?? { x: width * x, y: height * y, radius: height * (isWide ? 0.103 : 0.068) };
    const grown = isWide ? GROWS : 1;
    const goal = { ...end, radius: end.radius * grown };
    const rubyOfPhotograph = () => path.rubyAt(approach, [width * x, height * y], goal);

    // The engine takes over from the photograph as soon as something moves.
    const isEngineSeen = through < 1 && cover < 1, isWanted = into > 0.004 || now - pressedAt < PRESS;
    if (into > 0.004) photo.hurry(3);
    if (engine && !isDrawn && !isStill && isWanted && (photo.isDone || !photo.isLit)) {
      takeOver(now, isEngineSeen ? rubyOfPhotograph() : null);
      if (isEngineSeen) hold(settled(now));
    }
    if (isDrawn && isStill) giveBack();
    if (engine && !isDrawn && !isStill && isWanted && !photo.isDone) isUnfinished = true;
    let hole = null, ruby = null;
    if (engine) {
      hole = engine.move({
        approach, open, through, end, grown, settled: settled(now), from: swap?.from,
        second: isWide && !isStill ? smooth(...SECOND, into) : 0,
        apart: isStill ? 0 : smooth(...APART, into) * settled(now),
      });
      if (isDrawn) ruby = swap.from && now - swap.at < SWAP ? swap.from : hole.ruby;
      engine.show(isDrawn && isEngineSeen, p < plan.hold[0]);
      if (isDrawn && isEngineSeen && hole.hasMoved) {
        engine.director.renderNow();
        hasDrawn = true;
      }
      if (swap && now - swap.at < 900) isUnfinished = true;
    }
    parts.engine.style.visibility = isEngineSeen ? '' : 'hidden';
    if (isEngineSeen && (!isDrawn || now - swap.at < SWAP + 120)) path.lay(ruby ?? rubyOfPhotograph());
    path.hide(isDrawn && now - swap.at > SWAP + 40);
    if (into > 0.001) stayDrawn();
    else if (isDrawn && !resting) resting = setTimeout(goToRest, 700);

    // The second act is seen through the hole, and fills the window when the
    // ring has left it. Without the drawn engine it comes as one whole picture.
    const isAlone = !isStill && (!isDrawn || isWaiting);
    let share = smooth(0.02, 0.34, open);
    if (isStill) share = through;
    else if (isAlone) share = +(isWaiting ? through >= 1 : into > 1);
    parts.inside.classList.toggle('dissolves', isAlone && isEngineSeen);
    if (isAlone && alone !== null && alone !== share) changedAt = now;
    alone = isAlone ? share : null;
    const isDissolving = isAlone && now - changedAt < DISSOLVES;
    const isInsideSeen = (share > 0 || isDissolving) && cover < 1;
    if (isDissolving) isUnfinished = true;
    parts.inside.style.visibility = isInsideSeen ? 'visible' : 'hidden';
    if (isInsideSeen || isAlone) parts.inside.style.opacity = isInsideSeen ? share.toFixed(3) : 0;
    let isWhole = true;
    if (isInsideSeen) isWhole = cut(end, isDrawn && !isStill && through < 1 ? hole : null);
    parts.opening.style.visibility = isInsideSeen && !isWhole ? 'visible' : 'hidden';
    if (inside) {
      inside.show(into > 0.06 && cover < 1);
      if (isInsideSeen && inside.draw(p, engine?.director.name ?? dataset.scheme, light)) {
        parts.inside.classList.add('drawn');
        hasDrawn = true;
        if (board !== '') {
          board = '';
          leaveOnly();
        }
      }
    } else {
      parts.waiting.dataset.scene = scene;
      missingSince = isInsideSeen ? missingSince ?? now : null;
      if (isInsideLost ? into > 0.5 && cover < 1 : isInsideSeen && now - missingSince >= PATIENCE) showBoard(scene);
      else if (isInsideSeen && !isInsideLost) isUnfinished = true;
    }

    if (cover > 0) lightCover(cover, isStill, inside?.rubyAt(1) ?? { y: height * y, radius: height * 0.1 });
    if (into > 1 && (scene > 0 || cover > 0)) loadCover();
    if (hasDrawn) pace.watch(now, ask);
    if (isUnfinished && !document.hidden) ask();
  }

  /** Cuts the second act to the hole. Gives whether it fills the window. */
  function cut(end, hole) {
    const { width, height, isWide } = place, { style } = parts.inside;
    const right = width - end.x, below = height - end.y, nearest = Math.min(end.x, right, end.y, below);
    const isWhole = !hole || hole.hole > Math.hypot(Math.max(end.x, right), Math.max(end.y, below));
    style.transformOrigin = `${end.x}px ${end.y}px`;
    if (isWhole) {
      style.transform = style.clipPath = '';
      return true;
    }
    // While the hole grows, the second act comes closer as well.
    const grown = mix(isWide ? GROWS : 1, 1, smooth(nearest * 0.42, nearest * 0.86, hole.hole));
    const middle = [end.x + (hole.x - end.x) / grown, end.y + (hole.y - end.y) / grown];
    const at = middle.map((value) => `${value.toFixed(1)}px`);
    style.transform = `scale(${grown.toFixed(4)})`;
    style.clipPath = `circle(${(hole.hole / grown).toFixed(1)}px at ${at.join(' ')})`;
    parts.opening.style.transform = `translate(${hole.x}px, ${hole.y}px) scale(${(hole.hole / 400).toFixed(4)})`;
    parts.opening.style.opacity = hole.shade;
    return false;
  }

  // ---- The photograph and the engine ----

  function takeOver(now, from) {
    isDrawn = true;
    swap = { at: now, from: from && from.radius / path.rest.radius > 1.02 ? from : null };
    stayDrawn();
    engine.paint(dataset.scheme);
    engine.forget();
    parts.engine.classList.add('drawn');
    if (now - pressedAt < PRESS) {
      setTimeout(() => {
        if (isDrawn) engine.director.rev();
        pressedAt = -Infinity;
      }, 60);
    }
  }
  function giveBack() {
    isDrawn = false;
    parts.engine.classList.remove('drawn');
    stayDrawn();
    ask();
  }
  function stayDrawn() {
    clearTimeout(resting);
    resting = 0;
  }
  /** At the top of the page the photograph comes back, once the engine stands as it does in it. */
  async function goToRest() {
    resting = 0;
    if (!isDrawn || state.into > 0.001) return;
    const { director } = engine;
    const isPulled = pointer.some((value) => value);
    if (!director.idle || isPulled) {
      if (director.idle) {
        pointer = [0, 0];
        director.pointer(0, 0);
      }
      resting = setTimeout(goToRest, 250);
      return;
    }
    await photo.change(director.name);
    // Without the photograph, or the one of a new paint, the engine stays.
    if (!isDrawn || !photo.isThere || photo.scheme !== director.name) return;
    if (state.into <= 0.001 && director.idle) giveBack();
    else resting = setTimeout(goToRest, 300);
  }

  /** When the second act cannot be drawn, or not yet: the finished picture of the scene */
  function showBoard(scene) {
    if (board === scene) return;
    board = scene;
    let picture = parts.inside.querySelector(`[data-scene="${scene}"].board`);
    if (!picture) {
      picture = parts.scenes[scene].querySelector('.scene-still template').content.firstElementChild.cloneNode(true);
      picture.classList.add('board');
      picture.dataset.scene = scene;
    }
    // Over the picture of another scene, and below the canvas, which fades in over it
    parts.inside.querySelector('canvas').before(picture);
    const image = picture.querySelector('img');
    image.loading = 'eager';
    image.decode().then(() => {
      if (board !== scene) return;
      picture.getBoundingClientRect(); // It fades in from here.
      picture.classList.add('shown');
      leaveOnly(picture);
    }, () => leaveOnly());
  }
  /** Hides the other finished pictures when this one has covered them, or all when the act is drawn over them. */
  function leaveOnly(picture) {
    const now = board;
    setTimeout(() => {
      if (board !== now) return;
      for (const other of parts.inside.querySelectorAll('.board')) if (other !== picture) other.classList.remove('shown');
    }, 2 * DISSOLVES);
  }

  // ---- What is loaded, in the order in which the reader needs it ----

  const isUrgent = () => state.into > 0.35;
  const lost = (name) => (error) => console.warn(`The ${name} is not drawn: ${error.message}`);
  /**
   * Loads the engine and then the second act. When the window gets too low on
   * the way, it stops, and the next call goes on with what is missing.
   */
  async function load() {
    if (isLoading) return;
    isLoading = true;
    if (!isEngineTried) {
      await loadEngine().catch((error) => {
        lost('engine')(error);
        isEngineTried = true;
      });
    }
    if (isMoving() && !inside && !isInsideLost) {
      await loadInside().catch((error) => {
        lost('second act')(error);
        isInsideLost = true;
      });
    }
    isLoading = false;
    refit();
  }
  async function loadEngine() {
    const code = import('./engine-canvas.js');
    code.catch(() => {}); // It is awaited below.
    // The engine is built when the light has passed over its photograph.
    await photo.isShown(isUrgent);
    await idle();
    // Without its face, the engine is written on in another one.
    const faces = [500, 600].map((weight) => document.fonts.load(`${weight} 20px "Barlow Condensed"`));
    await Promise.race([Promise.allSettled(faces), wait(1500)]);
    const { openEngine } = await code;
    if (!isMoving()) return;
    const canvas = parts.engine.querySelector('canvas');
    const onLost = () => {
      engine = null;
      canvas.hidden = true;
      if (isDrawn) giveBack();
    };
    const opened = await openEngine(canvas, { scheme: dataset.scheme, ask, onLost });
    isEngineTried = true;
    if (!opened) {
      leave();
      stayWithPictures('its first picture takes more than two seconds');
      return;
    }
    if (isStill) opened.director.still(true);
    engine = opened;
    if (!isMoving()) engine.show(false);
    ask();
  }
  async function loadInside() {
    // It is built while the reader rests, or before it is needed.
    while (performance.now() - pace.movedAt < 260 && !isUrgent()) await wait(100);
    await idle();
    if (!isMoving()) return;
    const { openInside } = await import('./inside-canvas.js'), canvas = parts.inside.querySelector('canvas');
    const onLost = () => {
      inside = null;
      canvas.hidden = isInsideLost = true;
      ask();
    };
    inside = await openInside(canvas, { ask, onLost });
    if (state.into > OPENS[0]) insideAt = performance.now();
    else parts.inside.classList.add('drawn');
  }
  function close() {
    engine?.close();
    inside?.close();
    engine = inside = null;
  }

  // ---- From the moving page to the one of pictures, and back ----

  /** The reader stays at the same scene. */
  function leave() {
    if (!isMoving()) return;
    const [part, share, wasStill] = here, scene = part === 1 ? sceneOf(share, wasStill) : 0;
    if (isDrawn) giveBack();
    engine?.show(false);
    inside?.show(false);
    clearWords();
    clearCover();
    for (const element of [parts.engine, parts.inside, parts.opening]) element.removeAttribute('style');
    for (const name of ['--decide', '--words']) root.style.removeProperty(name);
    showPictures();
    const element = part === 0 ? null : part === 1 ? parts.scenes[scene] : parts.hand;
    jump(element ? element.getBoundingClientRect().top + scrollY : 0);
  }
  function enter([part, share]) {
    dataset.moving = '';
    window.ngxHome.showLayers();
    photo.finish();
    fit();
    if (part === 0) jump(0);
    else if (part < 4) jump(place.decide + shareOf(part - 1) * place.way);
    else jump(place.hand + share * parts.hand.offsetHeight - innerHeight / 2);
    ask();
    load();
  }

  // ---- What the reader does ----

  addEventListener('scroll', () => {
    pace.movedAt = performance.now();
    ask();
  }, { passive: true });
  addEventListener('resize', refit);
  document.addEventListener('visibilitychange', ask);
  document.fonts.ready.then(refit);
  let isFirst = true;
  const texts = new ResizeObserver(() => { // a reader has enlarged the text
    if (!isFirst) refit();
    isFirst = false;
  });
  for (const text of document.querySelectorAll('.scene h2, .scene .ruby')) texts.observe(text);
  if (matchMedia('(hover: hover)').matches) {
    addEventListener('pointermove', ({ clientX, clientY, pointerType }) => {
      if (isStill || !isMoving() || pointerType === 'touch') return;
      pointer = [clientX / place.width * 2 - 1, clientY / place.windowHeight * 2 - 1];
      if (isDrawn) engine.director.pointer(...pointer);
      if (resting) {
        clearTimeout(resting);
        resting = setTimeout(goToRest, 1200);
      }
      if (state.into > 0.9) ask();
    }, { passive: true });
  }
  // With the keyboard, the page goes to where the focus is, but not when its
  // words are shown whole already, as after the menu has closed. While the motion
  // is stopped they are whole under the cover too. The words of the first act are
  // gone further down, and the header is under the cover.
  const isByKey = ({ target }) => isMoving() && target.matches(':focus-visible');
  const goToScene = (scene) => jump(place.decide + shareOf(scene) * place.way);
  parts.scenes.forEach((element, i) => element.addEventListener('focusin', (event) => {
    if (isByKey(event) && (state.cover > 0 || Number(element.style.opacity) < 1)) goToScene(i);
  }));
  parts.title.addEventListener('focusin', (event) => { if (isByKey(event) && state.into > 0.12) jump(0); });
  parts.halt.addEventListener('focusin', (event) => { if (isByKey(event) && state.cover > 0) jump(0); });
  for (const element of [parts.header, parts.menu]) {
    element.addEventListener('focusin', () => element.classList.toggle('front', isMoving() && state.cover > 0));
    element.addEventListener('focusout', () => element.classList.remove('front'));
  }

  if (isMoving()) {
    fit();
    read(); // A window that is too low already asks at once for the place of the reader.
    ask();
    load();
    const focused = parts.scenes.findIndex((element) => element.contains(document.activeElement));
    if (focused >= 0) goToScene(focused);
  }

  return {
    /** The window has become high enough for the moving page, or too low for it. */
    arrange(moves, seen) {
      if (moves === isMoving()) return;
      if (moves) enter(seen);
      else leave();
    },
    /** Paints the drawn engine as the page is. Gives false when the photograph has to do it. */
    paint() {
      if (isDrawn) engine.director.paint(dataset.scheme);
      else engine?.paint(dataset.scheme);
      ask();
      return isDrawn;
    },
    /** Runs the engine once. `isAnswered`: its photograph has answered the press already. */
    press({ isAnswered = false } = {}) {
      if (state.into > 0.3 || isStill || !isMoving()) return;
      if (isDrawn) {
        engine.director.rev();
        return;
      }
      pressedAt = performance.now();
      if (!isAnswered) {
        photo.hurry(3);
        if (!engine) photo.flash();
      }
      ask();
    },
    stop(value) {
      isStill = value;
      if (value) pointer = light = [0, 0];
      engine?.director.still(value);
      refit();
    },
  };
}
