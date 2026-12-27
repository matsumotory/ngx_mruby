// Where the engine is in the photographs of the first screen of the home page.
// The photographs are rendered with the camera of its model (art/engine/), and
// the styles of the page lay lights over them. A low window shows the middle
// part of the wide one (art/engine/encode.mjs).
import fs from 'node:fs';
import { STONE, aim, compose, engineAt, viewMatrix } from '../../art/engine/model/camera.js';
import { RUBY } from '../../art/engine/model/engine.js';
import { M4 } from '../../art/engine/model/mesh.js';
import { VIEWS } from '../../art/engine/views.mjs';

// encode.mjs makes files when it runs, so its constant is read as text.
const LOW = new Function(`return ${/\bLOW = (\{[^}]*\})/.exec(fs.readFileSync(new URL('../../art/engine/encode.mjs', import.meta.url), 'utf8'))[1]}`)();

/** `composed` is the size for which the camera composes the picture, of which the photograph shows `width` from `left`. */
function photograph(composed, { left, width } = { left: 0, width: composed[0] }) {
  const height = composed[1], { view } = compose(...composed), matrix = viewMatrix(aim(view, 0, ...composed));
  const { scale } = engineAt(view, 0, ...composed, STONE);
  /** Where a point of the engine is in the photograph, as shares of its width and its height */
  const placeOf = (p) => {
    const [x, y] = M4.point(matrix, p), w = matrix[3] * p[0] + matrix[7] * p[1] + matrix[11] * p[2] + matrix[15];
    return [((x / w + 1) / 2 * composed[0] - left) / width, (1 - y / w) / 2];
  };
  return { width, height, axis: view.y, placeOf, ruby: { place: placeOf([0, 0, STONE]), radius: scale * RUBY.radius / width } };
}

export const PHOTOGRAPHS = {
  wide: photograph(VIEWS['see-pc'].window), tall: photograph(VIEWS['see-phone'].window), low: photograph(VIEWS['see-pc'].window, LOW),
};
