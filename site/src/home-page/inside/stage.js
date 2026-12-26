// Draws the inside of the engine. The same state always gives the same
// picture: nothing here knows the time or the page.
import {
  changingArray, cornerArray, emptyTexture, meshArray, openCanvas, pictureTexture, shrink, surface,
} from '../engine/gl.js';
import { M4, Mesh, VERTEX, cross, unit } from '../engine/mesh.js';
import { DARK, MATERIAL, insidePalette } from '../engine/paint.js';
import { addRuby, facets } from '../engine/ruby.js';
import { bake } from './bake.js';
import { HEIGHT, RUBY, insideCamera } from './camera.js';
import { lightsAt } from './lights.js';
import { PLACES } from './places.js';
import { momentAt, partsAt } from './scenes.js';
import { buildSet } from './set.js';
import { LIGHTS, SHADERS } from './shaders.js';
import { drawSheet } from './sheet.js';
import { wordsAt } from './words.js';

// What is behind the set is out of focus: the radius of its blur in pixels, in
// a picture of the height HEIGHT. It is drawn with a third of the pixels.
const BLUR = 3.0, COARSER = 3;
const EXPOSURE = 1.25;   // as for the engine (engine/stage.js)
const DEEP = 0.42;       // the brightness of what is far back
const FILL = 1.7;        // the strength of the low lamp in front

/**
 * Resolves with the stage once the browser has prepared the shaders. The page
 * has to load the face of the words before (sheet.js).
 *   prepare(layout)   builds one set, 'wide' or 'tall', and bakes its light.
 *                     draw() does it if it has not been done.
 *   draw(state, look) draws one picture in the present size of the canvas.
 *                     The state is { p, layout, ax, ay, aspect } (camera.js),
 *                     `scheme` one of the engine (engine/paint.js), and
 *                     `light` how far the pointer has moved the main lamps.
 */
export async function loadInside(canvas, { onLost } = {}) {
  const { gl, programs } = await openCanvas(canvas, SHADERS, onLost);
  return createInside(gl, programs);
}

function createInside(gl, programs) {
  if (!gl.getExtension('EXT_color_buffer_float')) gl.getExtension('EXT_color_buffer_half_float');

  // ---- Everything that stays ----
  const planes = facets(), stoneMesh = new Mesh();
  addRuby(stoneMesh, planes, RUBY.scale);
  const stone = meshArray(gl, stoneMesh.data()), corners = cornerArray(gl), quads = changingArray(gl, [3, 2, 4, 4, 4]);
  programs.ruby.use({ uFacets: planes.flat() });
  const uSheet = pictureTexture(gl, drawSheet(), gl.SRGB8_ALPHA8, { multiplied: true });
  const drawArray = (array, from = 0, to = array.length) => {
    array.bind();
    gl.drawElements(gl.TRIANGLES, to - from, gl.UNSIGNED_INT, from * 4);
  };

  const sets = {};
  function prepare(layout) {
    if (sets[layout]) return sets[layout];
    const { set, glass, behind } = buildSet(layout), { baked, heights: heightsAt } = PLACES[layout];
    // The triangles of the painted panels come first: they have a program of their own.
    const panels = [], others = [];
    for (let t = 0; t < set.indices.length; t += 3) {
      const isPanel = set.vertices[set.indices[t] * VERTEX + 8] === MATERIAL.armor;
      (isPanel ? panels : others).push(...set.indices.subarray(t, t + 3));
    }
    const sorted = { ...set, indices: new Uint32Array([...panels, ...others]) };
    const shapes = [ // `first` is the number of the first vertex in the tables of light.
      { array: meshArray(gl, sorted), first: 0, count: set.count },
      { array: meshArray(gl, behind), first: set.count, count: behind.count },
    ];
    const draw = (program, values, { points = false } = {}) => {
      program.use(values);
      for (const { array, first, count } of shapes) {
        program.use({ uFirst: first });
        if (points) {
          array.bind();
          gl.drawArrays(gl.POINTS, 0, count);
        } else drawArray(array);
      }
    };
    const { openness, reach, heights } = bake(gl, programs,
      { count: set.count + behind.count, baked, heightsAt, draw });
    sets[layout] = {
      set: shapes[0], behind: shapes[1], glass: meshArray(gl, glass), panels: panels.length,
      tables: { uOpenness: openness, uReach: reach }, map: { uHeights: heights, uHeightsAt: heightsAt },
    };
    return sets[layout];
  }

  // ---- What depends on the size of the picture ----
  // The pictures of what is behind, before and after its blur
  let size = [0, 0], sharp = null, blurred = null;
  function resize(width, height) {
    if (width === size[0] && height === size[1]) return;
    size = [width, height];
    for (const picture of [sharp, blurred]) {
      picture?.dispose();
      if (picture) gl.deleteTexture(picture.texture);
    }
    const picture = (levels, depthFormat) => {
      const texture = emptyTexture(gl, gl.RGBA8, width, height, { soft: true, levels });
      return { texture, ...surface(gl, width, height, { colors: [texture], depthFormat }) };
    };
    sharp = picture(2, gl.DEPTH_COMPONENT24); // with one smaller copy, which the blur reads
    blurred = picture();
  }

  // ---- One picture ----

  /** Draws flat pictures in space (lights.js, words.js) in one go. */
  function drawQuads(list, uView, camera) {
    if (!list.length) return;
    const forward = unit(camera.eye.map((x, i) => camera.at[i] - x)), right = unit([-forward[2], 0, forward[0]]);
    const up = cross(right, forward), numbers = [];
    for (const { at, width, height, color, opacity, kind, cell, along, isFlat, more = [0, 0, 0, 0] } of list) {
      const x = along ?? (isFlat ? [1, 0, 0] : right);
      const y = along ? unit(cross(along, forward)) : isFlat ? [0, 1, 0] : up;
      for (const [a, b] of [[-1, -1], [1, -1], [1, 1], [-1, -1], [1, 1], [-1, 1]]) { // two triangles
        numbers.push(...at.map((middle, i) => middle + x[i] * a * width / 2 + y[i] * b * height / 2));
        if (cell) {
          const [left, top, w, h] = cell;
          numbers.push(left + w * (a + 1) / 2, top + h * (1 - b) / 2, ...color, opacity, left, top, left + w, top + h);
        } else numbers.push(a, b, ...color, opacity, kind, 0, 0, 0);
        numbers.push(...more);
      }
    }
    const count = quads.fill(numbers);
    programs.quads.use({ uView, uSheet });
    gl.drawArrays(gl.TRIANGLES, 0, count);
  }

  let colors = null, colorsOf = null;
  function draw(state, { scheme = 'midnight', light = [0, 0, 0] } = {}) {
    const { layout = 'wide' } = state, { set, behind, glass, panels, tables, map } = prepare(layout);
    const width = gl.drawingBufferWidth, height = gl.drawingBufferHeight;
    resize(Math.round(width / COARSER), Math.round(height / COARSER));
    const given = { ...state, aspect: state.aspect || width / height }, camera = insideCamera(given);
    const moment = momentAt(given), { matrices, flap, flapTurn } = partsAt(given, moment);
    const { balls, glows, lights } = lightsAt(moment, camera.unit), near = lights.slice(0, LIGHTS);
    const uView = M4.multiply(
      M4.perspective(camera.fov, width / height, 0.4, 20, ...camera.shift), M4.look(camera.eye, camera.at));
    if (colorsOf !== scheme) {
      const { color, coat } = insidePalette(scheme);
      colors = { uColor: color, uCoat: coat };
      colorsOf = scheme;
    }
    // What the shaders of the set, the ruby and the glass share
    const shared = {
      ...map, uView, uEye: camera.eye, uSize: [width, height], uKey: light, uTube: [0, 0, 0, 0], uFill: FILL,
      uFire: moment.fire, uLights: near.length,
    };
    if (near.length) { // WebGL refuses an empty list.
      shared.uLightFrom = near.flatMap(({ from, strength }) => [...from, strength]);
      shared.uLightTo = near.flatMap(({ to, strength, end = strength }) => [...to, end]);
      shared.uLightColor = near.flatMap(({ color }) => color);
    }
    const drawSolid = (program, { array, first }, from, to, differences) => {
      program.use({
        ...shared, ...colors, ...tables, uSheet, uFirst: first, uParts: matrices, uFallen: moment.fallen,
        uDial: moment.dial, uLate: moment.late, uFlap: flap, uFlapTurn: flapTurn,
        uExposure: EXPOSURE, uDeep: DEEP, ...differences,
      });
      drawArray(array, from, to);
    };
    const backdrop = (texture, uBlur) => {
      programs.backdrop.use({ uPicture: texture, uBlur });
      corners.bind();
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    };

    gl.disable(gl.BLEND);
    gl.disable(gl.CULL_FACE);
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LEQUAL);
    gl.depthMask(true);
    gl.clearColor(...DARK, 1);

    // 1. What is behind, and out of focus
    sharp.bind();
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    drawSolid(programs.behind, behind, 0, behind.array.length, { uSize: size });
    shrink(gl, sharp.texture);
    gl.disable(gl.DEPTH_TEST);
    blurred.bind();
    const blur = BLUR / HEIGHT[layout];
    backdrop(sharp.texture, [blur * height / width, blur]);

    // 2. The set, the ruby, and what is behind wherever nothing stands in front of it
    gl.enable(gl.DEPTH_TEST);
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.viewport(0, 0, width, height);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    drawSolid(programs.panels, set, 0, panels);
    drawSolid(programs.others, set, panels, set.array.length);
    programs.ruby.use(shared);
    drawArray(stone);
    backdrop(blurred.texture, [0, 0]);

    // 3. The requests, the glass of the tubes over them, their light over the glass, and the words over everything
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.depthMask(false);
    drawQuads(balls, uView, camera);
    programs.glass.use(shared);
    gl.enable(gl.CULL_FACE);
    drawArray(glass);
    gl.disable(gl.CULL_FACE);
    drawQuads(glows, uView, camera);
    gl.disable(gl.DEPTH_TEST);
    drawQuads(wordsAt(moment, camera.unit, given.aspect), uView, camera);
    gl.depthMask(true);
    gl.disable(gl.BLEND);
  }

  return {
    gl, prepare: (layout) => { prepare(layout); }, draw,
    dispose: () => gl.getExtension('WEBGL_lose_context')?.loseContext(),
  };
}
