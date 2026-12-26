// The canvas of the second act. It is large only while the act is near.
import { M4 } from '../engine/mesh.js';
import { RUBY, insideCamera } from '../inside/camera.js';
import { loadInside } from '../inside/stage.js';
import { clamp } from './curves.js';
import { pace } from './pace.js';
import { place } from './places.js';

/** The state of inside/ for a time p: the ruby stands where the way in ends. */
const stateAt = (p) => ({
  p, layout: place.isWide ? 'wide' : 'tall',
  ax: place.ruby[0], ay: place.ruby[1] * place.height / place.insideHeight,
});

export async function openInside(canvas, { ask, onLost }) {
  canvas.width = canvas.height = 8;
  const stage = await loadInside(canvas, { onLost });
  let isLarge = false, drawn = '', leaving = 0;
  stage.prepare(stateAt(0).layout);
  const inside = {
    /** Where its ruby is in the frame, and how large: { x, y, radius } in pixels */
    rubyAt(p) {
      const { width, insideHeight: height } = place;
      const { eye, at, fov, shift } = insideCamera({ ...stateAt(p), aspect: width / height });
      const [x, y, z] = M4.point(M4.look(eye, at), [0, 0, RUBY.z]), scale = height / 2 / Math.tan(fov / 2) / -z;
      return {
        x: width / 2 * (1 + shift[0]) + x * scale, y: height / 2 * (1 - shift[1]) - y * scale,
        radius: scale * RUBY.scale,
      };
    },
    resize() {
      drawn = '';
      if (!isLarge) return;
      const ratio = clamp(devicePixelRatio || 1, 1.25, 1.6) * pace.quality;
      const width = Math.round(place.width * ratio), height = Math.round(place.insideHeight * ratio);
      if (canvas.width !== width || canvas.height !== height) Object.assign(canvas, { width, height });
      ask();
    },
    show(isClose) {
      clearTimeout(leaving);
      if (isClose && !isLarge) {
        isLarge = true;
        inside.resize();
      } else if (!isClose && isLarge) {
        leaving = setTimeout(() => {
          isLarge = false;
          canvas.width = canvas.height = 8;
        }, 600);
      }
    },
    /** Draws the time p, if anything has changed. The pointer (-1 to 1) moves the lamps. */
    draw(p, scheme, [x, y]) {
      const next = [p.toFixed(5), scheme, x.toFixed(3), y.toFixed(3), canvas.width].join();
      if (next === drawn || !isLarge) return false;
      drawn = next;
      stage.draw(stateAt(p), { scheme, light: [x * 0.5, -y * 0.3, 0] });
      return true;
    },
    close() { stage.dispose(); },
  };
  return inside;
}
