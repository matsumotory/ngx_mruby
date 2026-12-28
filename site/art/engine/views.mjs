// What is photographed: two views of the engine, for a wide window and for a phone, each in every paint of the page.
import { compose, engineAt } from './model/camera.js';
import { SCHEMES } from './model/paint.js';

/**
 *   window      the size in CSS pixels that the camera of the page composes the picture for (camera.js)
 *   scale       the pixels of the largest finished picture for one of these: the wide one covers a screen of 3840 x 2160,
 *               and without its sides one of 2064 x 2752, and the tall one a phone's
 *   finer       how much larger it is rendered. It is made smaller after its light has become colors, so that a glint
 *               does not leave a jagged edge.
 *   floor       In a tall window the title stands on the floor, so what the floor mirrors fades there: from one share
 *               of the height to another, down to a part of its light.
 */
export const VIEWS = {
  'see-pc': { window: [1920, 900], scale: 2.4, finer: 1.25 },
  'see-phone': { window: [402, 940], scale: 3, finer: 1.6, floor: { from: 0.58, to: 0.76, left: 0.32 } },
};
export const PAINTS = Object.keys(SCHEMES);
/** The paint in which the page opens. Only it has pictures of the lights that go on. */
export const FIRST_PAINT = 'midnight';

/** The sizes of the largest finished picture of a view, and of its render: [width, height] in pixels */
export const sizeOf = (view) => VIEWS[view].window.map((length) => length * VIEWS[view].scale);
export function renderedSize(view) {
  const [width, height] = sizeOf(view), rendered = Math.round(width * VIEWS[view].finer);
  return [rendered, Math.round(rendered * height / width)];
}

/** Where the point (0, 0, z) of the engine is in a picture of this size: { x, y, scale }, the pixels of a unit there */
export const onAxis = (view, [width, height], z) =>
  engineAt(compose(...VIEWS[view].window).view, 0, width, height, z);
