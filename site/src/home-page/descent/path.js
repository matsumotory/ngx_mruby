// Where the photograph of the engine lies. At the top it fills the first
// screen as home.css has it. While the drawn engine is not there yet, it
// comes closer like the camera does, and while the two change places it
// follows the drawn one.
import { box } from '../photo.js';
import { mix, smooth } from './curves.js';

/**
 * The photographs in their own pixels: their size, the point that home.css
 * puts on the line of the red light, and the ruby (x, y, radius). They were
 * composed by compose() of engine/camera.js for the size `composed`: the low
 * one is the wide one without its sides. test-home-page.mjs compares the
 * ruby with the camera of the engine.
 */
export const PHOTOGRAPHS = {
  wide: { width: 1920, height: 900, composed: [1920, 900], point: [0.62, 0.46], ruby: [1214.204, 410.415, 52.562] },
  tall: { width: 402, height: 940, composed: [402, 940], point: [0.62, 0.37], ruby: [263.2, 345.763, 32.619] },
  low: { width: 1200, height: 900, composed: [1920, 900], point: [0.6203, 0.46], ruby: [768.204, 410.415, 52.562] },
};
const OWN = ['left', 'top', 'width', 'height', 'margin', 'aspectRatio', 'transformOrigin'];
let times = 1, now = null;

export const path = {
  photograph: PHOTOGRAPHS.wide,
  scale: 1,               // CSS pixels for one pixel of the photograph
  corner: [0, 0],         // its upper left corner in the frame
  point: [0, 0],          // where its point on the line is
  rest: null,             // its ruby at the top of the page: { x, y, radius }
  /**
   * Reads where the styles have the photograph. A browser rounds the edges of
   * a box to whole pixels, up to half a pixel away from the drawn engine. So
   * the box gets a whole multiple of its own size, and a transform, which is
   * not rounded, puts it where it was.
   */
  fit(name) {
    const { width, height, point, ruby } = PHOTOGRAPHS[name], { style } = box;
    for (const property of OWN) style[property] = '';
    style.transform = 'none';
    const place = box.getBoundingClientRect(), frame = box.parentNode.getBoundingClientRect();
    const scale = place.width / width, left = place.left - frame.left, top = place.top - frame.top;
    times = Math.max(1, Math.ceil(scale - 0.001));
    Object.assign(style, {
      left: 0, top: 0, width: `${width * times}px`, height: `${height * times}px`,
      margin: 0, aspectRatio: 'auto', transformOrigin: '0 0',
    });
    Object.assign(path, {
      photograph: PHOTOGRAPHS[name], scale, corner: [left, top],
      point: [left + point[0] * width * scale, top + point[1] * height * scale],
      rest: { x: left + ruby[0] * scale, y: top + ruby[1] * scale, radius: ruby[2] * scale },
    });
    path.lay(now ?? path.rest);
  },
  /** Lays the photograph so that its ruby is there. */
  lay(ruby) {
    const [x, y, radius] = path.photograph.ruby, scale = ruby.radius / radius;
    now = ruby === path.rest ? null : ruby;
    const way = `${(ruby.x - x * scale).toFixed(3)}px, ${(ruby.y - y * scale).toFixed(3)}px`;
    box.style.transform = `translate(${way}) scale(${(scale / times).toFixed(6)})`;
  },
  /**
   * The ruby on the way in, for the photograph alone: from where it is at the
   * top of the page to `end`, past the point of the frame that the camera
   * goes to.
   */
  rubyAt(approach, [x, y], end) {
    const { rest } = path, k = smooth(0, 1, approach), grown = Math.exp(Math.log(end.radius / rest.radius) * k);
    const away = (1 - k) * grown * (1 - 0.55 * k);
    return {
      x: mix(x, end.x, k) + (rest.x - x) * away, y: mix(y, end.y, k) + (rest.y - y) * away,
      radius: rest.radius * grown,
    };
  },
  /** Under the drawn engine, the photograph is not painted. */
  hide(isHidden) {
    const value = isHidden ? 'hidden' : '';
    if (box.style.visibility !== value) box.style.visibility = value;
  },
};
