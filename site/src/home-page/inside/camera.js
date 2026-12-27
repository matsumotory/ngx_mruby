// The camera inside the engine. The page lays the first and the second act
// over each other with the same formulas, so nothing here touches the graphics
// processor.
import { clamp, mix, smooth } from '../engine/mesh.js';
import { FALLS, FOLDS, LENGTH, PANS, TILT } from './cues.js';

/**
 * The ruby on the front of the set (places.js): the height of its center, and
 * its radius. The camera looks at its center.
 */
export const RUBY = { z: 0.060, scale: 0.186 };

const DEGREES = Math.PI / 180;
const FOV = 26;                                   // the height of the picture, in degrees
/** The height of the picture that everything is made for, in pixels */
export const HEIGHT = { wide: 900, tall: 874 };
const ASPECT = { wide: 1.6, tall: 0.46 };         // and its width divided by its height

// The view at the start of the act, where it takes over from the first one,
// and the views of the three scenes: the direction from the ruby to the camera
// (yaw, pitch, in degrees), how many pixels a unit has at the ruby (`unit`),
// and where the ruby is in the picture (x, y, 0 to 1 from the upper left).
// While a flap is down, the view goes on slowly to `drift`: a picture that
// stands still while the reader scrolls would look stuck.
const VIEWS = {
  wide: [
    { yaw: 0, pitch: 0, unit: 500, x: 0.62, y: 0.46 },
    { yaw: -5, pitch: 22, unit: 470, x: 0.575, y: 0.475, drift: { yaw: -3.4, unit: 479 } },
    { yaw: 7, pitch: 17, unit: 645, x: 0.437, y: 0.490, drift: { yaw: 8.4, unit: 656 } },
    { yaw: 0, pitch: 14, unit: 412, x: 0.62, y: 0.300, drift: { pitch: 12.8, unit: 419 } },
  ],
  tall: [
    { yaw: 0, pitch: 0, unit: 321.5, x: 0.62, y: 0.37 },
    { yaw: 0, pitch: 21, unit: 262, x: 0.420, y: 0.47, drift: { yaw: 1.6, unit: 267 } },
    { yaw: 4, pitch: 16, unit: 440, x: 0.860, y: 0.445, drift: { yaw: 5.4, unit: 448 } },
    { yaw: 0, pitch: 14, unit: 262, x: 0.62, y: 0.325, drift: { pitch: 12.8, unit: 267 } },
  ],
};

/**
 * The view at `p`, with the names of VIEWS. `ax` and `ay` say where the page
 * has the ruby at the start, and `ax` also where the red line is at the end.
 */
export function viewAt({ p = 0, layout = 'wide', ax, ay }) {
  const time = clamp(p) * LENGTH, views = VIEWS[layout];
  // How far each view has drifted. It goes on at the same pace while the flap folds up.
  const drifted = [0, ...FALLS.map(([falls], i) =>
    clamp((time - falls - 0.030) / (FOLDS[i][0] - falls - 0.030), 0, 2))];
  const given = [{ x: ax, y: ay }, {}, {}, { x: ax }];
  const at = (i, name) => {
    const own = given[i][name] ?? views[i][name];
    return mix(own, views[i].drift?.[name] ?? own, drifted[i]);
  };
  const raised = smooth(...TILT, time), toSecond = smooth(...PANS[0], time), toThird = smooth(...PANS[1], time);
  return Object.fromEntries(['yaw', 'pitch', 'unit', 'x', 'y'].map((name) =>
    [name, mix(mix(mix(at(0, name), at(1, name), raised), at(2, name), toSecond), at(3, name), toThird)]));
}

/**
 * 1 in the tall window of a phone, 0 in that of a tablet, and between the two
 * in between, so that no picture jumps while a window gets wider
 */
export const phoneness = (aspect) => clamp((0.74 - aspect) / 0.08);

/**
 * The camera itself, for a picture whose width is `aspect` times its height:
 * its place `eye`, the point `at` that it looks at, the height of the picture
 * `fov` in radians, `shift`, the place of that point in the picture (-1 to 1,
 * y upwards), and `unit` for this picture. A narrower one shows all of the
 * width, so everything in it is smaller.
 */
export function insideCamera(state) {
  const { p = 0, layout = 'wide', aspect = ASPECT[layout] } = state, view = viewAt(state), time = clamp(p) * LENGTH;
  const unit = view.unit * Math.min(1, aspect / ASPECT[layout]);
  // On a low phone the title would cover the lower destination of the first
  // scene, so the picture is a little higher. A tablet has room below it.
  const low = layout === 'tall' ? clamp((aspect - 0.50) / 0.08) * phoneness(aspect) : 0;
  const up = 0.045 * low * (1 - smooth(...PANS[0], time)) * smooth(...TILT, time);
  const fov = FOV * DEGREES, distance = HEIGHT[layout] / 2 / Math.tan(fov / 2) / unit;
  const yaw = view.yaw * DEGREES, pitch = view.pitch * DEGREES, at = [0, 0, RUBY.z];
  const back = [Math.sin(yaw) * Math.cos(pitch), Math.sin(pitch), Math.cos(yaw) * Math.cos(pitch)];
  return {
    eye: at.map((x, i) => x + back[i] * distance), at, fov, unit,
    shift: [2 * view.x - 1, 1 - 2 * (view.y - up)],
  };
}
