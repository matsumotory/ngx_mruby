// The way around the engine follows the scroll position, softly but at once,
// and rests where the reader rests. A press on the play button lets the page
// scroll by itself, by a timetable of its own (plan.js), and a reader who
// touches it goes on from exactly there.
import { clamp, mix, smooth } from './curve.js';
import { FINE } from './line.js';
import { FAR, between, carried } from './screen.js';
import { ANSWER, ANSWERS, END, OFFERS, PICTURE, READS, SECONDS, WINDOWS, WORDS, frameOf, heldAt, partAt, placeOfSign, play, scroll, signAt } from './plan.js';

const { dataset } = document.documentElement;
const SOFT = 85;      // ms: how the playhead follows the scroll position
const REST = 170;     // ms without a new position: the reader rests
const REACH = 0.42;   // the furthest way to a sharp picture, in its own time
const STILL = 2.5;    // Until then all pictures are the same, and every moment is sharp.
const LEAP = 8; // Whoever goes so far at once, about a window, has gone to another place, and not through what lies between.
const HAZE = [15.6, 17.9], CLEAR = [14.8, 18.4]; // One place dissolves into the next here. Nobody rests in it, but before or after it.
const PER_SECOND = 1.7; // of its own time, while the ruby answers

/** How far something is there that comes from a to b and goes from c to d */
const there = ([a, b, c, d], time) => smooth(a, b, time) * (1 - smooth(c, d, time));

/** `photo` is the photograph of the first screen (photo-way.js), `parts` the elements with data-words, `windowHeight` gives a window in px. */
export function createPlayer({ canvas, photo, parts, shade, remote, windowHeight, isTurning, formOf }) {
  let film = null, still = null, time = 0, goal = 0, movedAt = 0, last = 0, frame = 0, seconds = 0, mode = 'hand';
  let clear = 0, sharp = null, parked = null, hasSign = false; // a small picture stands for a part of the way
  const timeOfScroll = () => scroll.at(clamp(scrollY / windowHeight(), 0, WINDOWS));
  const scrollOfTime = (at) => Math.ceil(scroll.inverse(at) * windowHeight() - 0.01);
  /** Where the stage starts to leave the window */
  const endOfStage = () => canvas.closest('.home').offsetHeight - innerHeight;

  // ---- What is on the screen ----

  const words = parts.map((element) => {
    const name = element.dataset.words;
    return { element, at: WORDS[name], answer: ANSWERS[name], reads: READS[name], offer: OFFERS[name], isBeside: !['see', 'hand'].includes(name), shown: -1 };
  });
  function showWords() {
    let most = 0;
    for (const part of words) {
      const shown = Math.round(there(part.at, time) * 200) / 200, { style } = part.element;
      if (part.isBeside && shown) {
        most = Math.max(most, shown);
        shade.dataset.for = part.element.dataset.words;
      }
      // Its second line comes when it has happened, and then the button below it.
      // A reader who jumps over a part has never seen it, and its second line does not stay behind.
      if (part.answer) style.setProperty('--a', shown ? smooth(...part.answer, time).toFixed(3) : 0);
      if (part.reads) style.setProperty('--d', (smooth(...part.reads, time) * (1 - smooth(...part.answer, time))).toFixed(2));
      if (part.offer) {
        const offered = smooth(...part.offer, time);
        style.setProperty('--t', offered.toFixed(2));
        part.element.toggleAttribute('data-offers', offered > 0.5 && shown > 0.5);
      }
      if (shown === part.shown) continue;
      part.shown = shown;
      style.setProperty('--k', shown);
      part.element.toggleAttribute('data-goes', time > part.at[2]);
      part.element.toggleAttribute('data-shown', shown > 0.5);
    }
    // In a tall window the title goes and the next words come over the floor, in which one sees the ruby once more. The dark
    // behind both of them stays in between, or that light would be the first thing to look at.
    if (formOf() === 'phone' && time > 0 && time < WORDS.enter[1]) {
      most = Math.max(most, smooth(0, 0.6, time));
      shade.dataset.for = 'enter';
    }
    shade.style.opacity = most;
    shade.parentElement.style.setProperty('--names', words.at(-1).shown);
    remote.show({ progress: play.inverse(Math.min(END, time)) / SECONDS, away: Math.round(smooth(2.6, 4.2, time) * 100) / 100, isAtEnd: time > END - 0.4 });
  }
  const stage = canvas.closest('.stage'), header = document.querySelector('.home-header'), [heading, topics, license, behind] = ['.scene .words', '.handover', '.more', '.see .behind'].map((part) => stage.querySelector(part));
  const isNarrow = matchMedia('(max-width: 37.4375em)'); // There the topics stand below the last ruby, and not in it (home.css).
  let view; // the sizes of this window (frameOf)
  /** Measures the window. The last ruby holds what one can ask for (home.css). */
  function measure() {
    const { top } = stage.getBoundingClientRect(), edgeOf = (part) => part.getBoundingClientRect().top - top;
    view = { width: stage.clientWidth, height: stage.clientHeight, header: header.offsetHeight, words: edgeOf(heading), names: edgeOf(isNarrow.matches ? topics : license) };
    const { high, above } = frameOf(film.form, view, END);
    stage.style.setProperty('--ruby-top', `${Math.round(PICTURE[film.form].last[1] * high - above)}px`);
    photo.measure();
  }
  /** Where the pictures lie in the window at a moment: their size, and what is left of the window and above it, in px */
  function placeAt(at) {
    const { form } = film, { high, above } = frameOf(form, view, at), wide = high * PICTURE[form].shape;
    return { high, wide, above, left: (wide - view.width) * heldAt(at, form) };
  }
  function draw() {
    if (!film) return;
    if (!view) measure();
    film.screen.resize();
    const { reel, screen, form } = film, { high, wide, above, left } = placeAt(time), place = reel.placeOf(time), i = Math.floor(place), k = place - i;
    let a = reel.get(i), b = reel.get(Math.min(reel.count - 1, i + 1)), shown = k, ways = between(film.moves[i] ?? [], k);
    if (!a || !b) { // They are late. The nearest one that is there goes on as the camera does, or the film would stop and leap.
      const near = reel.nearest(place), sign = film.signs ? signAt(time) : -1, [comes, , , goes] = Object.values(WORDS)[partAt(time)];
      // While words are there, one of another part would stand behind the wrong ones: the small picture of their part takes its
      // place. Then none of another part comes back, also where no words are, until the pictures of the way are there again.
      const isOther = near === null || (Math.abs(near - place) > FAR && partAt(reel.timeOf(near)) !== partAt(time));
      hasSign = sign >= 0 && isOther && (hasSign || (time >= comes && time <= goes));
      if (hasSign) {
        a = b = film.signs;
        [shown, ways] = [0, Array(2).fill(placeOfSign(sign, form))];
      } else {
        if (near === null) return;
        a = b = reel.get(near);
        [shown, ways] = [0, Array(2).fill(carried(film.moves, near, place))];
      }
    } else hasSign = false;
    screen.show({
      a, b, k: shown, ways, sharp: sharp?.texture, clear,
      turn: Math.round(place),
      part: [view.width / wide, view.height / high, left / wide, above / high],
    });
    // The photograph of the first screen is the first picture of the film, but sharper. In some windows it stands elsewhere: it goes over to the film.
    const [across, down] = PICTURE[form].first, start = placeAt(0), way = smooth(0, 1.1, time);
    const { x, y, scale } = photo.wayTo(start.high, [across * start.wide - start.left, down * start.high - start.above]);
    photo.element.toggleAttribute('data-moves', way > 0);
    photo.element.style.transform = way ? `translate(${mix(0, x, way)}px, ${mix(0, y, way)}px) scale(${mix(1, scale, way)})` : '';
    // The film lies below it, and is seen where the photograph ends. When that is there, it goes: who stops on the way sees
    // one engine, and not two beside each other.
    canvas.style.opacity = smooth(0, 0.5, time).toFixed(3);
    photo.element.style.opacity = (1 - smooth(1.1, 1.7, time)).toFixed(3);
    behind.style.opacity = (1 - smooth(1.5, 2.3, time)).toFixed(3); // It hides the lower edge of the photograph.
  }

  // ---- A sharp picture while the film rests ----

  /** Brings the one for the place at which the film rests, or will rest. */
  let doubt = 0;
  async function sharpen(place, isNeeded = false) {
    const near = film?.stills.find(({ time: at }) => Math.abs(at - place) < 0.02);
    if (!near || mode !== 'hand' || sharp?.near === near) return;
    // Its way to the graphics processor holds the page up for some frames. A fine picture does without it, but for a slow line.
    // Where that one has not come after a second, the larger one does.
    if (!isNeeded && film.isWhole(near.time) && !film.reel.isSlow) {
      clearTimeout(doubt);
      doubt = setTimeout(() => { if (film && time === near.time && film.reel.sizeAt(film.reel.placeOf(time)) < FINE) sharpen(place, true); }, 1000);
      return;
    }
    const own = sharp = { near, texture: null };
    try {
      const answer = await fetch((film.isLarge() && near.large) || near.url);
      if (!answer.ok) return;
      const picture = await createImageBitmap(await answer.blob()); // It is taken apart beside the page, which an <img> would hold up.
      if (sharp === own) {
        film.screen.put(still ??= film.screen.texture(), picture);
        own.texture = still;
      }
      picture.close();
      wake();
    } catch { /* The film is still there. */ }
  }

  // ---- The playhead ----

  const isInHaze = (at) => at > HAZE[0] && at < HAZE[1], clearOf = (at) => (at < 16.3 ? CLEAR[0] : CLEAR[1]);
  /** Where the film rests: at the nearest sharp picture, or at one of its own */
  function placeToRest() {
    if (!film || goal < STILL || goal > END - 0.3) return goal < 0.3 ? 0 : goal;
    if (isInHaze(goal)) return parked ??= clearOf(goal);
    const near = film.stills.reduce((best, { time: at }) => (Math.abs(at - goal) < Math.abs(best - goal) ? at : best), Infinity);
    return Math.abs(near - goal) <= REACH ? near : film.reel.timeOf(film.reel.placeOf(goal));
  }
  function tick(now) {
    frame = 0;
    if (!('film' in dataset)) return; // The page shows its parts.
    const passed = Math.min(64, now - (last || now - 16)), before = time;
    last = now;
    let isDone = false, restsAt = null;
    if (mode === 'answer') {
      time = Math.min(ANSWER, time + (passed / 1000) * PER_SECOND);
      if (time > ANSWER - 0.7) delete dataset.answers;
      if (time >= ANSWER) {
        mode = 'hand';
        time = goal = END;
      }
    } else if (mode === 'play') {
      seconds = Math.min(SECONDS, seconds + passed / 1000);
      time = play.at(seconds);
      scrollTo({ top: scrollOfTime(time), behavior: 'instant' });
      if (seconds >= SECONDS) stop('end');
    } else {
      if (!isInHaze(goal)) parked = null;
      const rests = now - movedAt > REST, to = rests ? placeToRest() : parked ?? goal;
      // While the pictures go on to the place of the rest, what is to be seen there comes.
      const isFar = Math.abs(to - time) > LEAP;
      film?.reel.aim(rests || isFar ? film.reel.placeOf(to) : null, isFar);
      time += (to - time) * (1 - Math.exp(-passed / (rests ? 190 : SOFT)));
      if (Math.abs(to - time) < 0.004) time = to;
      if (rests) restsAt = to;
      // On a slow line the large one waits until the film is there: a finger that stops for a moment would hold up the small ones.
      if (rests && (time === to || !film?.reel.isSlow)) sharpen(to);
      isDone = rests && time === to;
      if (isDone) film?.reel.rest();
    }
    const isStill = isDone && sharp?.texture && Math.abs(sharp.near.time - time) < 0.02;
    clear = clamp(clear + (isStill ? passed / 260 : -passed / 90));
    if (!isStill && clear === 0 && sharp?.texture && sharp.near.time !== restsAt) sharp = null; // One that has come before the film is there stays.
    film?.reel.seek(film.reel.placeOf(time), Math.sign(time - before), mode === 'play');
    draw();
    showWords();
    dataset.time = time.toFixed(2);
    if (!isDone || (isStill ? clear < 1 : clear > 0) || film?.reel.isPutting) wake();
    else last = 0;
  }
  function wake() { frame ||= requestAnimationFrame(tick); }

  addEventListener('scroll', () => {
    // Below the end of the way, the header goes up with the stage.
    if ('film' in dataset) header.style.setProperty('--past', Math.max(0, Math.round(scrollY - endOfStage())));
    if (mode === 'play' || !('film' in dataset) || isTurning()) return;
    const now = timeOfScroll();
    if (Math.abs(now - goal) < 1e-4) return;
    mode = 'hand';
    delete dataset.answers;
    goal = now;
    movedAt = performance.now();
    wake();
  }, { passive: true });

  // ---- The play button ----

  /** The reader takes over: the page is where the film is. */
  function stop(why = 'hand') {
    if (mode !== 'play') return;
    mode = 'hand';
    goal = time;
    movedAt = performance.now();
    if (isInHaze(goal)) goTo(clearOf(goal));
    remote.set(why === 'end' ? 'end' : 'idle');
    wake();
  }
  /** The page is about to show its parts, which have no button that would end a run: neither a run nor the answer of the ruby goes on. */
  function leave() {
    stop();
    clearTimeout(doubt);
    film?.reel.leave();
    isWaiting = false;
    if (mode !== 'answer') return;
    mode = 'hand';
    time = goal = END;
    delete dataset.answers;
  }
  function run() {
    if (time > END - 0.4) {
      time = goal = 0;
      scrollTo({ top: 0, behavior: 'instant' });
    }
    seconds = play.inverse(time);
    parked = null;
    film?.reel.aim(null);
    mode = 'play';
    last = 0;
    remote.set('play');
    wake();
  }
  // A card covers the page (ask.js): the film waits, and goes on when the card is closed.
  let isWaiting = false;
  document.addEventListener('ngx:card', ({ detail: isOpen }) => {
    if (isOpen) {
      isWaiting ||= mode === 'play';
      stop();
    } else if (isWaiting) {
      isWaiting = false;
      run();
    }
  });
  const OWN = '[data-run], [data-open], .card'; // They say themselves what happens to the run.
  // Whatever the reader does with the page itself ends the run. The pointer may still be on the button that a wheel turns over.
  for (const sign of ['wheel', 'touchstart', 'pointerdown']) {
    addEventListener(sign, ({ target }) => { if (mode === 'play' && (sign === 'wheel' || !target.closest?.(OWN))) stop(); }, { passive: true, capture: true });
  }
  addEventListener('keydown', ({ key, target }) => {
    if (mode === 'play' && !(target.closest?.(OWN) && [' ', 'Enter'].includes(key)) && !['Shift', 'Meta', 'Control', 'Alt'].includes(key)) stop();
  }, { capture: true });
  document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); });

  // Whoever comes to a part with the keyboard sees it, and the button of a scene with its answer.
  for (const { element, at, offer } of words) {
    element.addEventListener('focusin', () => {
      if (!('film' in dataset) || mode === 'play' || (offer ? 'offers' in element.dataset : there(at, time) >= 0.5)) return;
      goTo(offer ? offer[1] + 0.1 : at[1] < 0 ? 0 : at[1] > 100 ? END : at[1]);
    });
  }
  function goTo(at) {
    scrollTo({ top: scrollOfTime(at), behavior: 'instant' });
  }

  // The reader has handed over an ask (ask.js): the ruby lights.
  document.addEventListener('ngx:handed', () => {
    if (!film || mode === 'play' || time < END - 1.2) return;
    mode = 'answer';
    time = END;
    dataset.answers = '';
    wake();
  });

  goal = time = timeOfScroll();
  showWords();
  return {
    get time() { return time; },
    /** Where the film goes: the moment of the scroll position, or the place at which it waits outside the haze */
    get goal() { return mode === 'hand' ? parked ?? goal : time; },
    /** The same, also before the film knows that the page has been scrolled */
    get place() { return timeOfScroll(); },
    get isRunning() { return mode === 'play'; },
    /** Which picture is on the screen, for the checks: a sharp one, a fine, full or small one of the film, or one from before or after */
    get shown() {
      if (clear > 0.5) return 'sharp';
      return ['near', 'small', 'full', 'fine'][film?.reel.sizeAt(film.reel.placeOf(time)) ?? 0];
    },
    /** How long this device takes for a run of each size, in ms, for the gauge */
    get work() { return film?.reel.work ?? {}; },
    /** The bytes that have come for the film. Safari does not say how much another host has sent. */
    get taken() { return film?.reel.taken ?? 0; },
    /** The film has been loaded: { reel, screen, stills, moves, form }, and whether the window has the pixels for the larger stills */
    give(loaded) {
      film = loaded;
      sharp = view = null;
      clear = 0;
      film.reel.seek(film.reel.placeOf(time), 0);
      wake();
    },
    wake,
    /** The small pictures of all parts have come. */
    sign(room) {
      film.signs = room;
      wake();
    },
    /** The window has another size, and the same moment of the film stays. */
    fit() {
      if (scrollY <= scrollOfTime(END)) scrollTo({ top: scrollOfTime(Math.min(END, time)), behavior: 'instant' });
      goal = Math.min(END, time);
      view = null;
      wake();
    },
    toggle: () => (mode === 'play' ? stop() : run()),
    stop, leave, goTo, formOf,
  };
}
