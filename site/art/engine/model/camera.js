// The camera of the engine. The page lays the photograph, the engine and the
// second act over each other with the same formulas, so nothing here touches
// the graphics processor.
//
// A view:
//   yaw, pitch   the direction from the engine to the camera (radians)
//   distance     how far the camera is away
//   fov          the height of the picture (degrees)
//   x, y         where the line of the red light, and the height of the axis,
//                are in the picture: 0 to 1 from the upper left corner
//   near         the same at the end of the way in: yaw and pitch (0: from
//                the front), x and y (as at the start), and `radius`, that of
//                the ruby as a share of the height of the picture
// `approach` is the way in, 0 to 1.
import { OUTLET, RUBY } from './engine.js';
import { M4, cross, mix, smooth, unit } from './mesh.js';

/** The depth on the axis to which the way in leads: the ruby */
export const STONE = 0.34;
const RADIUS_NEAR = { wide: 0.1033, tall: 0.0684 };

/** Where the red light is in a window with the title beside the engine, and whether it is one (home.css) */
export const BESIDE = 0.70;
export const isBeside = (width, height) => width >= 860 && width * 3 >= height * 4;

/**
 * The composition for a picture of this size: its view, `shade`, how much of
 * the lower left goes dark for the title, and `band`, the light on the wall
 * behind (place, width, strength). In a tall picture the engine fills the
 * width, and there is room for the title below.
 */
export function compose(width, height) {
  const aspect = width / height;
  if (aspect > 1) {
    // Beside the title, the engine stands further to the right. On the way in it comes to the line of the other acts.
    const x = isBeside(width, height) ? BESIDE : 0.62;
    return {
      view: { yaw: -0.35, pitch: -0.055, distance: 9.6, fov: 22, x, y: 0.46, near: { x: 0.62 } },
      shade: 0.20, band: [0.95, 2.15, 0.155],
    };
  }
  const fov = 2 * Math.atan(Math.max(0.1430 / aspect, 0.312)) * 180 / Math.PI;
  return {
    view: { yaw: -0.33, pitch: -0.05, distance: 9.4, fov, x: 0.62, y: 0.37 },
    shade: 0.15, band: [0.2, 3.0, 0.11],
  };
}

/** The camera itself, in the studio, for a picture of width by height pixels */
export function aim(view, approach, width, height) {
  const near = { yaw: 0, pitch: 0, x: view.x, y: view.y, ...view.near };
  const k = smooth(0, 1, approach), fov = view.fov * Math.PI / 180, lens = Math.tan(fov / 2);
  const radius = near.radius || (width > height ? RADIUS_NEAR.wide : RADIUS_NEAR.tall);
  // Equal steps of the way in make the picture grow by equal factors.
  const distance = Math.exp(mix(Math.log(view.distance), Math.log(RUBY.radius / (2 * lens * radius)), k));
  const yaw = mix(view.yaw, near.yaw, k), pitch = mix(view.pitch, near.pitch, k);
  const target = [0, 0, mix(OUTLET[2], STONE, k)];
  const back = [Math.sin(yaw) * Math.cos(pitch), Math.sin(pitch), Math.cos(yaw) * Math.cos(pitch)];
  const forward = back.map((x) => -x), right = unit([-forward[2], 0, forward[0]]), up = cross(right, forward);
  return {
    target, distance, fov, lens, aspect: width / height,
    focal: height / 2 / lens,                             // the pixels of a unit at the distance 1
    eye: target.map((x, i) => x + back[i] * distance), back, forward, right, up,
    shift: [2 * mix(view.x, near.x, k) - 1, 1 - 2 * mix(view.y, near.y, k)], // of the target, -1 to 1
  };
}

/** From the studio to the picture, for a camera as `aim` gives it */
export function viewMatrix({ fov, aspect, distance, shift, eye, target }) {
  const lens = M4.perspective(fov, aspect, Math.max(0.3, distance - 3), distance + 9, ...shift);
  return M4.multiply(lens, M4.look(eye, target));
}

/**
 * Where the point (0, 0, z) of the axis is in the picture, in pixels from the
 * upper left corner, and how many pixels a unit has there
 */
export function engineAt(view, approach, width, height, z) {
  const { target, focal, distance, back, right, up, shift } = aim(view, approach, width, height);
  const depth = z - target[2], scale = focal / (distance - depth * back[2]);
  return {
    x: (1 + shift[0]) / 2 * width + depth * right[2] * scale,
    y: (1 - shift[1]) / 2 * height - depth * up[2] * scale,
    scale,
  };
}
