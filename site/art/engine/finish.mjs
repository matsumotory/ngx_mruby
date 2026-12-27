// From the renders of Blender to pictures as the page shows them: switches the lights of a render on or off, lays the
// front layer over the rear one, turns light into the numbers of the screen, and draws the red light over everything.
// All of it is as in the drawn engine (site/src/home-page/engine/), which takes the place of the photograph.
//
// Reads WORK_DIR/studio.json and NAME.front.exr, NAME.rear.exr, NAME.ruby.exr and NAME.ruby.json beside each other.
import { REST } from '../../src/home-page/engine/director.js';
import { clamp, dot, mix, smooth } from '../../src/home-page/engine/mesh.js';
import { BEAM, RUBY_GLOW } from '../../src/home-page/engine/paint.js';
import { openExr } from '../lib/exr.mjs';
import { readJson, work } from '../lib/paths.mjs';
import { VIEWS } from './views.mjs';

/** What is on in each picture, with the names of STATE in stage.js */
const STATES = {
  lit: REST,
  dark: { load: 0, fire: 0, beam: 0 },                    // before the lights go on
  bare: { load: 1, fire: 0, beam: 0 },                    // the lamps alone
  bright: { load: 1, fire: 1.25, beam: 1, pulse: 0.5 },   // the ruby at its brightest
};

/** How strong each group of lights is (GROUPS in blender/render.py) */
function strengths({ load, fire, beam }) {
  const groups = (names, strength) => Object.fromEntries(names.map((name) => [name, strength]));
  return {
    sky: 1, wall: mix(0.55, 1, load), room: mix(0.05, 1, load),
    lamp: 2.2 * fire ** 0.75 + 2.4 * fire ** 2, cup: fire ** 2, fire: fire ** 0.75, beam,
    ...groups(['top', 'front', 'fill', 'edge', 'low', 'card'], load),
    ...groups(['left', 'right', 'back', 'kick', 'gear'], mix(0.62, 1, load)), // They draw an outline in the dark.
  };
}

/** Reads a render, and mixes its lights for each of the states. */
function readLayer(file, states) {
  const { width, height, read } = openExr(file), lights = states.map((state) => strengths(STATES[state]));
  const pictures = states.map(() => new Float32Array(width * height * 3));
  for (const group of Object.keys(lights[0])) {
    if (lights.every((light) => !light[group])) continue;
    const { R, G, B } = read(group);
    lights.forEach(({ [group]: strength }, k) => {
      if (!strength) return;
      const picture = pictures[k];
      [R, G, B].forEach((channel, c) => {
        for (let i = 0; i < channel.length; i++) picture[i * 3 + c] += channel[i] * strength;
      });
    });
  }
  return { width, height, read, pictures };
}

/** Lays the second render of the ruby, which has less noise, over the first one. It fades in over 24 pixels. */
function layRuby(front, ruby, [left, top]) {
  front.pictures.forEach((picture, k) => {
    for (let y = 0; y < ruby.height; y++) {
      for (let x = 0; x < ruby.width; x++) {
        const share = Math.min(1, Math.min(x, y, ruby.width - 1 - x, ruby.height - 1 - y) / 24);
        const to = ((top + y) * front.width + left + x) * 3, from = (y * ruby.width + x) * 3;
        for (let c = 0; c < 3; c++) picture[to + c] += (ruby.pictures[k][from + c] - picture[to + c]) * share;
      }
    }
  });
}

/** Lets what the floor mirrors fade towards the lower edge (`floor` in views.mjs). */
function fadeFloor({ width, height, pictures }, { from, to, left }) {
  for (let y = 0; y < height; y++) {
    const share = mix(1, left, smooth(from, to, y / height));
    for (const picture of pictures) {
      for (let i = y * width * 3; i < (y + 1) * width * 3; i++) picture[i] *= share;
    }
  }
}

/** tone() of studio.js: from light to a number of the screen, 0 to 1 */
const tone = (x) => (x > 0 ? clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14)) ** (1 / 2.2) : 0);

/**
 * Lays the front layer over the rear one, and turns the light into numbers of the screen. The front layer has light
 * only where it covers the picture, by `covered`.
 */
function develop(front, rear, covered, width, height) {
  const picture = new Float32Array(front.length);
  for (let y = 0, i = 0; y < height; y++) {
    for (let x = 0; x < width; x++, i++) {
      const across = (x + 0.5) / width - 0.5, down = (y + 0.5) / height - 0.5;
      const vignette = 1 - 0.55 * (across * across + down * down);
      for (let c = i * 3; c < i * 3 + 3; c++) picture[c] = tone((front[c] + rear[c] * (1 - covered[i])) * vignette);
    }
  }
  return picture;
}

/**
 * Draws the lines of light into a picture: the part 4 of render() in stage.js, and its LINE_FRAGMENT. `depth` is how
 * far away the engine is at each pixel.
 */
function drawLights(picture, width, height, { camera, floor, outlet, ruby }, { fire, beam, pulse = 0 }, depth) {
  const focal = height / 2 / camera.lens, isTall = width < height;
  /** From the studio to the picture: x, y in pixels from the upper left corner, and the distance */
  const project = (point) => {
    const way = point.map((x, i) => x - camera.eye[i]), distance = -dot(camera.back, way);
    return [
      (1 + camera.shift[0]) / 2 * width + dot(camera.right, way) * focal / distance,
      (1 - camera.shift[1]) / 2 * height - dot(camera.up, way) * focal / distance, distance,
    ];
  };
  const line = (from, to, half, middle, glow, [thin, soft, start, end], isHidden = () => false) => {
    const a = project(from), b = project(to), length = Math.hypot(b[0] - a[0], b[1] - a[1]);
    const along = length > 1e-3 ? [(b[0] - a[0]) / length, (b[1] - a[1]) / length] : [0, -1];
    const halves = [half * focal / a[2], half * focal / b[2]], reach = Math.max(...halves);
    const first = [0, 1].map((k) => Math.max(0, Math.floor(Math.min(a[k], b[k]) - reach)));
    const last = [width, height].map((size, k) => Math.min(size - 1, Math.ceil(Math.max(a[k], b[k]) + reach)));
    for (let y = first[1]; y <= last[1]; y++) {
      for (let x = first[0]; x <= last[0]; x++) {
        const dx = x + 0.5 - a[0], dy = y + 0.5 - a[1], way = dx * along[0] + dy * along[1], i = y * width + x;
        const k = clamp(way / Math.max(length, 1)), across = dy * along[0] - dx * along[1];
        const d = Math.hypot(across, Math.max(0, -way, way - length)) / mix(...halves, k);
        if (d >= 1 || isHidden(way, i)) continue;
        const core = Math.exp(-d * d * thin), haze = (1 - d) ** 2.6 * soft, strength = mix(start, end, k);
        for (let c = 0; c < 3; c++) { // It never burns out: light + picture * (1 - light)
          const light = clamp((middle[c] * core + glow[c] * haze) * strength);
          picture[i * 3 + c] = light + picture[i * 3 + c] * (1 - light);
        }
      }
    }
  };
  if (beam) {
    const at = (y) => [outlet[0], y, outlet[2]], stronger = 1 + 0.9 * pulse;
    const brighter = ([r, g, b]) => [r, g + 0.20 * pulse, b + 0.20 * pulse];
    const glow = [BEAM.glow[0] * stronger, BEAM.glow[1], BEAM.glow[2] * stronger];
    // The cup of its outlet hides its upper end.
    const distance = project(outlet)[2], isHidden = (way, i) =>
      way < 0.03 * focal / distance && depth[i] < distance - 0.004;
    line(outlet, at(floor), 0.075, brighter(BEAM.middle), glow, [115, 0.40, 1, 1], isHidden);
    // In the floor: a faint line that leads down, and on it a clear one as long as the light above, with a soft end
    const end = floor - (isTall ? 2.6 : 3.4), clearEnd = Math.max(end, 2 * floor - outlet[1]), up = 1 + 0.18 * pulse;
    const middle = brighter(BEAM.mirrored);
    line(at(floor), at(end), 0.085, BEAM.middle, BEAM.glow, [80, 0.36, 0.115 + 0.05 * pulse, isTall ? 0.06 : 0.12]);
    line(at(floor), at(clearEnd), 0.075, middle, glow, [115, 0.40, 0.92 * up, 0.50 * up]);
    line(at(clearEnd), at(Math.max(end, clearEnd - 0.14)), 0.075, middle, glow, [115, 0.40, 0.50 * up, 0]);
  }
  if (fire) { // the glow around the ruby
    const z = ruby.z + 0.06;
    line([0, 0, z], [0, 1e-4, z], 0.50, [0, 0, 0], RUBY_GLOW, [1, 0.26 * fire, 1, 1]);
  }
}

/**
 * The finished pictures of a view in some states: { width, height, lit, ... }, as floats of the numbers of the screen.
 * `name` is that of its renders in WORK_DIR. A draft has no second render of the ruby.
 */
export function finish(name, view, states, isDraft = false) {
  const file = (layer) => work(`${name}.${layer}`), front = readLayer(file('front.exr'), states);
  if (!isDraft) layRuby(front, readLayer(file('ruby.exr'), states), readJson(file('ruby.json')).corner);
  const rear = readLayer(file('rear.exr'), states), { width, height } = front;
  if (VIEWS[view].floor) fadeFloor(rear, VIEWS[view].floor);
  const covered = front.read('alpha').V;
  const depth = front.read('depth').V.map((distance, i) => (covered[i] > 0.5 ? distance : Infinity));
  const studio = readJson(work('studio.json')), { camera } = studio.views[view], finished = { width, height };
  states.forEach((state, k) => {
    finished[state] = develop(front.pictures[k], rear.pictures[k], covered, width, height);
    drawLights(finished[state], width, height, { ...studio, camera }, STATES[state], depth);
  });
  return finished;
}
