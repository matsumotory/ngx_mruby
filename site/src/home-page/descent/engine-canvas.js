// The drawn engine on the way in: its camera, the hole that its petals open,
// and when its canvas may be small. It starts as the photograph lies, and
// ends with the ruby where the second act has it, as large and seen from the
// same side.
import { STONE, compose, engineAt } from '../engine/camera.js';
import { PETAL, RING } from '../engine/decals.js';
import { createDirector } from '../engine/director.js';
import { OUTLET, RUBY } from '../engine/engine.js';
import { loadStage } from '../engine/stage.js';
import { clamp, mix, smooth } from './curves.js';
import { pace } from './pace.js';
import { path } from './path.js';
import { place } from './places.js';

const DEGREE = Math.PI / 180;
// The direction at the end of the way in, that of the second act
const NEAR = { yaw: -9 * DEGREE, pitch: -8 * DEGREE };
const RIM = 0.318; // the depth of the rim of the ring
// Just outside the golden ring: the hole starts there.
const HOLE = Math.max(...RING.rim.map(([radius]) => radius)) * RUBY.radius + 0.006;
const PIXELS = 6e6; // at most, for the canvas (engine/director.js)

/**
 * The tip of the four petals that open last, as partMatrices() of
 * engine/engine.js turns them: its distance from the axis, and its depth
 */
function petalTip(open) {
  const turned = smooth(0, 1, clamp(open * 1.28 - 0.28)), angle = PETAL.tilt + 2.02 * turned;
  const radius = PETAL.hinge - PETAL.length * Math.cos(angle);
  return { radius, z: 0.318 + 0.052 * turned + PETAL.length * Math.sin(angle) };
}

/**
 * The view between the photograph, whose ruby is at `from`, and the way in,
 * whose view is `view` with the ruby at `to`. `share` is how far it has come.
 */
function between(view, approach, share, from, to) {
  const { width, height } = place, k = smooth(0, 1, approach), lens = Math.tan(view.fov * Math.PI / 360);
  const near = RUBY.radius / (2 * lens * view.near.radius);
  const yaw = mix(view.yaw, mix(view.yaw, view.near.yaw, k), share);
  const pitch = mix(view.pitch, mix(view.pitch, view.near.pitch, k), share);
  const far = Math.log(view.distance), distance = Math.exp(mix(far, mix(far, Math.log(near), k), share));
  const radius = Math.exp(mix(Math.log(from.radius), Math.log(to.radius), share));
  const depth = STONE - mix(OUTLET[2], STONE, k);
  const focal = radius / RUBY.radius * (distance - depth * Math.cos(yaw) * Math.cos(pitch));
  const seen = {
    ...view, yaw, pitch, distance, fov: 360 / Math.PI * Math.atan(height / 2 / focal), x: 0.5, y: 0.5,
    near: { yaw, pitch, x: 0.5, y: 0.5, radius: RUBY.radius * focal / height / distance },
  };
  const now = engineAt(seen, approach, width, height, STONE);
  const x = 0.5 + (mix(from.x, to.x, share) - now.x) / width, y = 0.5 + (mix(from.y, to.y, share) - now.y) / height;
  return { ...seen, x, y, near: { ...seen.near, x, y } };
}

/**
 * Resolves with the engine, drawn once where nobody sees it, or with nothing
 * when that takes more than two seconds.
 */
export async function openEngine(canvas, { scheme, ask, onLost }) {
  const stage = await loadStage(canvas, { onLost }), director = createDirector(stage, { paint: scheme });
  let view, look, isLarge = true, isVisible = true, drawn = '', size = '', leaving = 0;

  const engine = {
    director,
    /** The next frame is drawn, whatever it was before. */
    forget() { drawn = ''; },
    resize() {
      const { width, height } = place, next = [width, height, pace.quality].join();
      if (isLarge && next !== size) {
        size = next;
        director.resize(width, height, clamp(Math.sqrt(PIXELS / (width * height)), 1, 2) * pace.quality);
      }
      drawn = '';
    },
    /**
     * The camera of the photograph: the same direction and distance, and the
     * lens for the size in which the photograph lies. So their edges meet.
     */
    fit() {
      const { photograph, scale } = path, composition = compose(...photograph.composed), [x, y] = place.ruby;
      const focal = photograph.height / 2 / Math.tan(composition.view.fov * Math.PI / 360) * scale;
      view = { ...composition.view, fov: 360 / Math.PI * Math.atan(place.height / 2 / focal), x, y };
      look = { shade: composition.shade, band: composition.band };
      engine.resize();
      ask();
    },
    /**
     * Sets the picture: how far the reader is on the way in (`approach`), the
     * petals are open and the hole has passed the window (`through`), all 0 to
     * 1. `end` is the ruby of the second act there, `grown` its size in the
     * hole. `settled` goes from 0 to 1 while the engine takes over from a
     * photograph on the way, whose ruby was at `from`. Gives where the hole
     * and the ruby are, and whether anything has moved.
     */
    move({ approach, open, through, end, grown, second, apart, settled, from }) {
      const { width, height, isWide } = place;
      const radius = end.radius / height * grown * Math.exp(Math.log(isWide ? 5.6 : 7) * through);
      let seen = { ...view, near: { ...NEAR, x: end.x / width, y: end.y / height, radius } };
      const { x, y, scale } = engineAt(seen, approach, width, height, STONE);
      const ruby = { x, y, radius: scale * RUBY.radius };
      if (settled < 1) seen = between(seen, approach, settled, from, ruby);
      const next = [approach, open, through, second, apart, width, height, end.x, end.y, end.radius, settled].join();
      const hasMoved = next !== drawn;
      if (hasMoved) {
        drawn = next;
        director.set({ approach, open, view: seen, second: second || null, apart: apart || null, ...look });
      }
      const tip = petalTip(open), rim = engineAt(seen, approach, width, height, RIM);
      const hole = Math.max(rim.scale * HOLE, Math.min(
        rim.scale * 0.505, engineAt(seen, approach, width, height, tip.z).scale * tip.radius - 2,
      ));
      return { x: rim.x, y: rim.y, hole, ruby, hasMoved, shade: smooth(HOLE + 0.005, HOLE + 0.085, hole / rim.scale) };
    },
    /**
     * A canvas that nobody sees takes a lot of memory, so it gets small. That,
     * and the way back, happen while the first scene stands still (`isClose`):
     * in the moment when the engine appears, it would be felt.
     */
    show(value, isClose) {
      if (value !== isVisible) {
        isVisible = value;
        director.visible(value);
      }
      if (value || isClose) {
        clearTimeout(leaving);
        leaving = 0;
        if (isLarge) return;
        isLarge = true;
        engine.resize();
        director.visible(true);
        director.renderNow();
        director.visible(value);
      } else if (isLarge && !leaving) {
        leaving = setTimeout(() => {
          leaving = 0;
          isLarge = false;
          size = '';
          stage.resize(8, 8, 1);
        }, 600);
      }
    },
    /** Another paint, while nobody looks */
    paint(name) {
      if (director.name === name) return;
      director.still(true);
      director.paint(name);
      director.still(false);
    },
    close() {
      director.dispose();
      stage.dispose();
    },
  };

  engine.fit();
  const start = { approach: 0, open: 0, through: 0, grown: 1, second: 0, apart: 0, settled: 1 };
  engine.move({ ...start, end: { x: path.point[0], y: path.point[1], radius: place.height * 0.1 } });
  director.renderNow();
  const { gl } = stage, fence = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0), since = performance.now();
  gl.flush();
  while (gl.getSyncParameter(fence, gl.SYNC_STATUS) !== gl.SIGNALED) {
    await new Promise((resolve) => setTimeout(resolve, 30));
    if (gl.isContextLost()) return null;
    if (performance.now() - since > 2000 && !document.hidden) {
      engine.close();
      return null;
    }
  }
  engine.show(false, true);
  return engine;
}
