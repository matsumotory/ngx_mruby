// The engine in time: it runs when it is pressed, takes a new paint, and
// follows the pointer with some weight. The page gives it everything that
// follows the scroll position (`set`). Nothing is drawn while nothing changes.
import { compose } from './camera.js';
import { clamp, mix, smooth } from './mesh.js';

/** How long the engine runs and a new paint takes, in seconds */
export const RUN = 1.6, REPAINT = 1.6;
/** The engine at rest: the lamps are on, the ruby glows and the red light is there. */
export const REST = { load: 1, fire: 0.3, beam: 1, requests: 0, pulse: 0, run: 0, throttle: 0 };

// The ruby is brightest at BRIGHT seconds of a run, and takes COOL seconds to
// calm down again, longer than the engine runs.
const BRIGHT = 0.82, COOL = 2.0;
/** When everything that a press moves is at rest again, in seconds */
export const CALM = BRIGHT + COOL;
// How far the shaft turns in one run (radians): the teeth and the holes of
// the wheels are then where they were, so the last picture is the first one.
const TURN = Math.PI * 2.5;

/** What `seconds` of a run change of the engine at rest */
function running(seconds) {
  const progress = Math.pow(clamp(seconds / RUN), 0.8);
  const cooling = Math.pow(1 - clamp((seconds - BRIGHT) / COOL), 1.8);
  return {
    run: smooth(0, 0.20, seconds) * (1 - smooth(0.80, RUN, seconds)),
    throttle: smooth(0, 0.12, seconds) * (1 - smooth(0.62, 1.05, seconds)),
    crank: TURN * progress * progress * progress * (progress * (6 * progress - 15) + 10),
    requests: seconds < 0.58 ? clamp((seconds - 0.06) / (0.58 - 0.06)) : 0,
    fire: mix(REST.fire, 1.4, smooth(0.50, 0.74, seconds) * cooling),
    pulse: smooth(0.50, 0.74, seconds) * (1 - smooth(0.82, 1.55, seconds)),
  };
}

const withoutEmpty = (values) => Object.fromEntries(Object.entries(values).filter(([, value]) => value != null));

export function createDirector(stage, { paint = 'midnight' } = {}) {
  const now = () => performance.now() / 1000;
  let nextPaint = null, laterPaint = null; // a press during a repaint waits for its end
  // When each motion started, or null: a run, its ruby that calms down, and a repaint
  let ranAt = null, litAt = null, paintedAt = null;
  let crank = 0, isStill = false, isVisible = true, isAlive = true, given = {};
  let composition = compose(1.6, 1), size = [1, 1, 1];
  let request = 0, last = 0;               // the next frame, and the time of the one before
  let late = 0, quality = 1;               // on a slow computer, the picture gets coarser
  const pointer = { x: { at: 0, speed: 0, goal: 0 }, y: { at: 0, speed: 0, goal: 0 } };
  const axes = [pointer.x, pointer.y];

  function stateAt(t) {
    const run = ranAt === null ? null : running(t - ranAt), afterglow = litAt === null ? 0 : running(t - litAt).fire;
    const state = {
      ...REST, ...run, crank: crank + (run ? run.crank : 0),
      fire: Math.max(REST.fire, run ? run.fire : 0, afterglow),
      paint, nextPaint, repaint: paintedAt === null ? 0 : clamp((t - paintedAt) / REPAINT),
      shade: composition.shade, band: composition.band, ...given,
      view: { ...composition.view, ...given.view },
      pointer: [pointer.x.at, -pointer.y.at * 0.6],
    };
    const { approach = 0 } = state, weight = 1 - 0.8 * approach;
    state.shade *= 1 - smooth(0, 0.35, approach);
    state.view.yaw += pointer.x.at * 0.052 * weight;
    state.view.pitch += pointer.y.at * 0.026 * weight;
    return state;
  }
  const isMoving = () => ranAt !== null || litAt !== null || paintedAt !== null
    || axes.reduce((sum, axis) => sum + Math.abs(axis.speed) + Math.abs(axis.goal - axis.at), 0) > 2e-3;

  function frame() {
    request = 0;
    if (!isAlive || !isVisible || document.hidden) {
      last = 0;
      return;
    }
    const t = now(), passed = last ? Math.min(0.05, t - last) : 1 / 60;
    late = last && t - last > 0.024 ? late + 1 : Math.max(0, late - 0.5);
    last = t;
    if (late > 14 && quality > 0.5) {
      quality *= 0.8;
      late = 0;
      stage.resize(size[0], size[1], size[2] * quality);
    }
    // A heavy spring that does not swing over
    if (!isStill) {
      for (const axis of axes) {
        axis.speed += ((axis.goal - axis.at) * 26 - axis.speed * 9.6) * passed;
        axis.at += axis.speed * passed;
      }
    }
    if (litAt !== null && t - litAt >= CALM) litAt = null;
    if (ranAt !== null && t - ranAt >= RUN) {
      crank = (crank + TURN) % (Math.PI * 4);
      litAt = ranAt;
      ranAt = null;
    }
    if (paintedAt !== null && t - paintedAt >= REPAINT) {
      paint = nextPaint;
      nextPaint = laterPaint && laterPaint !== paint ? laterPaint : null;
      paintedAt = nextPaint ? t : null;
      laterPaint = null;
    }
    stage.render(stateAt(t));
    if (isMoving()) request = requestAnimationFrame(frame);
    else last = 0;
  }
  const ask = () => { if (!request && isAlive) request = requestAnimationFrame(frame); };
  const wake = () => {
    last = 0;
    ask();
  };
  document.addEventListener('visibilitychange', wake);

  return {
    /**
     * The size in CSS pixels. Thin lines of light would flicker at one pixel
     * for each, so there are up to two, but no more than six million in all.
     */
    resize(width, height, ratio = clamp(Math.sqrt(6e6 / (width * height)), 1, 2)) {
      size = [width, height, ratio];
      composition = compose(width, height);
      stage.resize(width, height, ratio * quality);
      ask();
    },
    /** Runs the engine once. Gives false when it runs already or stands still. */
    rev() {
      if (isStill || ranAt !== null) return false;
      ranAt = now();
      ask();
      return true;
    },
    paint(name) {
      if (isStill) {
        paint = name;
        nextPaint = laterPaint = paintedAt = null;
      } else if (paintedAt !== null) {
        laterPaint = name;
        return;
      } else if (name === paint) {
        return;
      } else {
        nextPaint = name;
        paintedAt = now();
      }
      ask();
    },
    /** Where the pointer is, -1 to 1 from the center of the picture */
    pointer(x, y) {
      if (isStill) return;
      pointer.x.goal = clamp(x, -1, 1);
      pointer.y.goal = clamp(y, -1, 1);
      ask();
    },
    /** Values for the picture (stage.js) that take the place of the own ones; null gives the own one back. */
    set(values) {
      given = withoutEmpty({ ...given, ...values });
      ask();
    },
    /** Stops all motion, in its final picture, or allows it again. */
    still(value) {
      isStill = value;
      if (isStill) {
        ranAt = litAt = paintedAt = null;
        for (const axis of axes) axis.at = axis.speed = axis.goal = 0;
        if (nextPaint) paint = laterPaint || nextPaint;
        nextPaint = laterPaint = null;
      }
      ask();
    },
    visible(value) {
      isVisible = value;
      wake();
    },
    /**
     * Draws now. What follows the scroll position has to be in the same frame
     * as the other layers of the page, or it would trail behind them.
     */
    renderNow() {
      cancelAnimationFrame(request);
      frame();
    },
    /** The paint that is there when all motion has ended */
    get name() { return laterPaint || nextPaint || paint; },
    get idle() { return !request; },
    get quality() { return quality; },
    dispose() {
      isAlive = false;
      cancelAnimationFrame(request);
      document.removeEventListener('visibilitychange', wake);
    },
  };
}
