// Draws the engine in its studio. The same state always gives the same
// picture: nothing here knows the time (director.js) or the page.
import { aim, viewMatrix } from './camera.js';
import { CELLS, SHEET, drawDecals, wayTo } from './decals.js';
import { FLOOR, OUTLET, PART, RUBY, buildEngine, intakePoint, partMatrices } from './engine.js';
import {
  compile, context, emptyTexture, link, meshArray, pictureTexture, prepared, shrink, surface,
} from './gl.js';
import { Mesh, clamp, mix, smooth } from './mesh.js';
import { BEAM, REQUEST, RUBY_GLOW, enginePalette } from './paint.js';
import { addRuby, facets } from './ruby.js';
import { SHADERS, TABLE } from './shaders.js';
import { bake } from './bake.js';

/**
 * What a picture depends on, besides its `view`, `shade` and `band`
 * (camera.js) and `throttle`, how far the throttles are open (as `run` if it
 * is missing). render() takes any of these; the rest is as here.
 */
const STATE = {
  load: 1,           // how far the lamps are on: 0 is the outline only, and between a tube of light passes
  fire: 0,           // the light in the ruby, 0 to 1.5
  beam: 0,           // how far the red light has come: 0.5 at the floor, 1 with its mirror image
  pulse: 0,          // how much brighter it is than at rest, 0 to 1
  requests: 0,       // the four green lights on their way into the intakes, 0 to 1
  run: 0,            // how fast the engine runs, 0 to 1
  crank: 0,          // how far its shaft has turned (radians)
  approach: 0,       // the way in, 0 to 1
  open: 0,           // how far the petals are open, 0 to 1
  second: 0,         // how far the lamps reach the second engine, 0 to 1
  paint: 'midnight', // the scheme (paint.js)
  nextPaint: null,   // the one that takes its place
  repaint: 0,        // how far it has come, 0 to 1
  pointer: [0, 0],   // where the pointer pulls the lamps, -1 to 1
};

// The second engine, which is the second worker, stands behind the first one
// at the left. On the way in it fills the dark there.
const SECOND = [-1.78, 0, -4.1];
const WALL = [Math.sin(-0.35), Math.cos(-0.35)]; // the direction in which the wall behind is
// The engine is brighter than the room around it, because in its rendered
// picture light also goes from one part to the other.
const EXPOSURE = 1.25;

/** Resolves with the stage once the browser has prepared the shaders. */
export async function loadStage(canvas, { onLost } = {}) {
  const gl = context(canvas);
  canvas.addEventListener('webglcontextlost', (event) => {
    event.preventDefault();
    onLost?.();
  });
  const names = Object.keys(SHADERS), started = names.map((name) => compile(gl, ...SHADERS[name]));
  await prepared(gl, started);
  return createStage(canvas, gl, Object.fromEntries(names.map((name, i) => [name, link(gl, started[i])])));
}

function createStage(canvas, gl, programs) {
  if (!gl.getExtension('EXT_color_buffer_float')) gl.getExtension('EXT_color_buffer_half_float');
  gl.getExtension('OES_texture_float_linear');

  // ---- Everything that stays ----
  const { body, bank } = buildEngine();
  const shapes = [
    { array: meshArray(gl, bank), first: body.count, vertices: bank.count, stride: PART.stride, times: 4 },
    { array: meshArray(gl, body), first: 0, vertices: body.count, stride: 0, times: 1 },
  ];
  const planes = facets(), stoneMesh = new Mesh();
  addRuby(stoneMesh, planes, RUBY.radius);
  const stone = meshArray(gl, stoneMesh.data()), nothing = gl.createVertexArray();
  programs.ruby.use({ uRuby: [0, 0, RUBY.z, RUBY.radius], uFacets: planes.flat() });
  programs.machine.use({ uExposure: EXPOSURE });
  const sheets = drawDecals();
  const uSheet = pictureTexture(gl, sheets.sheet, gl.RGBA8), uAir = pictureTexture(gl, sheets.air, gl.RGBA8);

  const uParts = emptyTexture(gl, gl.RGBA32F, 4, PART.count);
  const setParts = (state) => {
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, uParts);
    gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, 4, PART.count, gl.RGBA, gl.FLOAT, partMatrices(state));
  };
  const drawEngine = (program, values, asPoints = false) => {
    program.use({ ...values, uParts });
    for (const { array, first, vertices, stride, times } of shapes) {
      program.use({ uFirst: first, uVertices: vertices, uStride: stride });
      array.bind();
      if (asPoints) gl.drawArraysInstanced(gl.POINTS, 0, vertices, times);
      else gl.drawElementsInstanced(gl.TRIANGLES, array.length, gl.UNSIGNED_INT, 0, times);
    }
  };
  const uRows = Math.ceil((body.count + 4 * bank.count) / TABLE);
  const uOpenness = emptyTexture(gl, gl.RGBA16F, TABLE, uRows * 2);
  const uReach = emptyTexture(gl, gl.RGBA16F, TABLE, uRows * 2);
  bake(gl, programs, { openness: uOpenness, reach: uReach, rows: uRows, setParts, draw: drawEngine });

  // ---- What depends on the size of the picture ----
  let width = 0, height = 0, mirrored = null, second = null;
  /** A picture of half the size with smaller copies of itself */
  const halfPicture = () => {
    const w = Math.ceil(width / 2), h = Math.ceil(height / 2);
    const texture = emptyTexture(gl, gl.RGBA16F, w, h, { soft: true, levels: true });
    return { texture, ...surface(gl, w, h, { colors: [texture], depthFormat: gl.DEPTH_COMPONENT24 }) };
  };
  function resize(cssWidth, cssHeight, ratio) {
    const w = Math.max(1, Math.round(cssWidth * ratio)), h = Math.max(1, Math.round(cssHeight * ratio));
    if (w === width && h === height) return;
    width = canvas.width = w;
    height = canvas.height = h;
    for (const picture of [mirrored, second]) {
      picture?.dispose();
      if (picture) gl.deleteTexture(picture.texture);
    }
    second = null;
    mirrored = halfPicture();
  }

  // ---- One picture ----

  // The tube of light that passes when the lamps go on and when a new paint
  // arrives: where it is on its way (0 to 1; -1 for none)
  const tubeOf = ({ load, nextPaint, repaint }) => {
    if (nextPaint && repaint > 0 && repaint < 1) return repaint * 1.45 - 0.05;
    return load > 0 && load < 1 ? load * 1.34 - 0.13 : -1;
  };
  // The green lights. Each comes from outside, goes into its intake and ends
  // in it. `distance` is the way that is left, `strength` that of the light
  // itself, and `glow` what it gives to the walls of the trumpet.
  const requestsOf = ({ requests }) => [0, 1, 2, 3].map((k) => {
    const t = clamp(requests * 1.12 - k * 0.04), distance = mix(1.02, 0.02, Math.pow(t, 1.35));
    return {
      distance,
      strength: smooth(0, 0.12, t) * (1 - smooth(0.86, 1.0, t)),
      at: intakePoint(k, Math.max(distance, 0.10)),
      glow: smooth(0.25, 0.72, t) * (1 - smooth(0.84, 1, t)),
    };
  });

  let colors = null, colorsOf = '';
  function render(change) {
    const state = { ...STATE, ...change }, { approach, beam, fire, pulse, paint, nextPaint } = state;
    const camera = aim(state.view, approach, width, height), isTall = camera.aspect <= 1;
    const uView = viewMatrix(camera);
    if (colorsOf !== `${paint} ${nextPaint}`) {
      colorsOf = `${paint} ${nextPaint}`;
      const now = enginePalette(paint), next = enginePalette(nextPaint || paint);
      colors = {
        uColor: now.color, uCoat: now.coat, uInks: now.inks,
        uNextColor: next.color, uNextCoat: next.coat, uNextInks: next.inks,
      };
    }
    setParts(state);
    const requests = requestsOf(state), tube = tubeOf(state);

    // What all shaders of the studio share
    const studio = (own, uEye) => ({
      uView, uEye, uSize: [width, height],
      uKey: [own.pointer[0] * 1.5, 0, own.pointer[1] * 1.1],
      uTube: [
        2.0 - 4 * tube + 0.12, 0.20,
        tube > -0.5 ? 9.0 * smooth(-0.16, 0.0, tube) * (1 - smooth(1.05, 1.25, tube)) : 0, tube,
      ],
      uFill: mix(0.85, 4.5, smooth(0.2, 1, approach)),
      uLoad: state.load, uFire: own.fire, uBeam: own.beam, uPulse: 1 + 0.9 * pulse, uShade: own.shade,
    });
    // The ruby and the engine. The first one, its mirror image in the floor,
    // and the second one differ in a few values.
    const draw = ({ eye = camera.eye, isMirrored = false, isSecond = false, ...differences }) => {
      const own = { ...state, ...differences };
      const values = {
        ...studio(own, eye),
        uMirror: +isMirrored,
        uMove: isSecond ? SECOND : [0, 0, 0],
        uDim: isSecond ? 0.46 * state.second : 0,
      };
      programs.ruby.use(values);
      stone.bind();
      gl.drawElements(gl.TRIANGLES, stone.length, gl.UNSIGNED_INT, 0);

      const { x, y, width: faceWidth, height: faceHeight } = CELLS.face0;
      drawEngine(programs.machine, {
        ...values, ...colors, uSheet, uAir, uOpenness, uReach, uRows,
        uOpen: smooth(0, 1, state.open), uSpin: state.run, uRepaint: nextPaint ? state.repaint : 0,
        uRequests: requests.flatMap(({ at, glow }) => [...at, glow * (isMirrored && isTall ? 0.12 : 1)]),
        uFaceEnd: [(x + faceWidth + 2) / SHEET, (y + faceHeight + 2) / SHEET],
        uHeads: [isSecond ? 4 : 0, 1, 2, 3].flatMap((k) => wayTo('face0', 'face' + k)),
      });
    };
    const clear = (alpha) => {
      gl.clearColor(0, 0, 0, alpha);
      gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    };

    gl.enable(gl.CULL_FACE);
    gl.enable(gl.DEPTH_TEST);
    gl.depthMask(true);
    gl.depthFunc(gl.LEQUAL);
    gl.disable(gl.BLEND);

    // 1. What the floor mirrors. It is lit as if seen from the mirrored eye,
    // or it would show nothing but the dark underside.
    if (approach < 0.9) {
      mirrored.bind();
      clear(0);
      gl.frontFace(gl.CW);
      draw({
        isMirrored: true, eye: [camera.eye[0], 2 * FLOOR - camera.eye[1], camera.eye[2]],
        shade: state.load < 1 ? Math.max(state.shade, 0.8) : state.shade,
      });
      gl.frontFace(gl.CCW);
      shrink(gl, mirrored.texture);
    }
    // 2. The second engine
    if (state.second > 0) {
      second ??= halfPicture();
      second.bind();
      clear(0);
      draw({
        isSecond: true, eye: camera.eye.map((x, i) => x - SECOND[i]),
        pointer: [state.pointer[0] + 0.8, state.pointer[1]], shade: 0, beam: 0, fire: 0.05,
      });
      shrink(gl, second.texture);
    }
    // 3. The engine, and the room around it
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.viewport(0, 0, width, height);
    clear(1);
    draw({});
    gl.disable(gl.CULL_FACE);
    programs.room.use({
      ...studio(state, camera.eye),
      uForward: camera.forward, uRight: camera.right, uUp: camera.up,
      uShift: camera.shift, uLens: [camera.lens * camera.aspect, camera.lens],
      uWall: WALL, uBand: state.band,
      uMirrored: mirrored.texture, uMirrorMost: isTall ? 0.5 : 0.9,
      uFade: isTall ? [0.515, 1.60, 0.68] : [0, 1, 0],
      uSecond: (state.second > 0 ? second : mirrored).texture,
      uSecondBlur: state.second > 0 ? 0.0046 : 0,
      // It comes out of the dark with its light, not as a black shape before.
      uSecondSeen: smooth(0, 0.65, state.second),
    });
    gl.bindVertexArray(nothing);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    // 4. The lines of light, blended so that they never burn out. `profile`
    // is how thin the middle is, how strong the glow, and the brightness at
    // the start and at the end.
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_COLOR);
    gl.depthMask(false);
    programs.line.use({ uView, uSize: [width, height], uFocal: camera.focal });
    const line = (uFrom, uTo, uWidth, uMiddle, uGlow, uProfile) => {
      programs.line.use({ uFrom, uTo, uWidth, uMiddle, uGlow, uProfile });
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    };
    requests.forEach(({ distance, strength }, k) => {
      if (strength <= 0) return;
      line(intakePoint(k, distance), intakePoint(k, distance + 0.42), 0.105,
        REQUEST.middle, REQUEST.glow, [110, 0.50, strength, 0]);
    });
    if (beam > 0) {
      const at = (y) => [OUTLET[0], y, OUTLET[2]], stronger = 1 + 0.9 * pulse;
      const brighter = ([r, g, b]) => [r, g + 0.20 * pulse, b + 0.20 * pulse];
      const glow = [BEAM.glow[0] * stronger, BEAM.glow[1], BEAM.glow[2] * stronger];
      line(OUTLET, at(mix(OUTLET[1], FLOOR, clamp(beam * 2))), 0.075, brighter(BEAM.middle), glow, [115, 0.40, 1, 1]);
      if (beam > 0.5) {
        // In the floor: a faint line that leads down, and on it a clear one
        // as long as the light above, with a soft end
        const end = FLOOR - (isTall ? 2.6 : 3.4) * clamp((beam - 0.5) * 2), up = 1 + 0.18 * pulse;
        const middle = brighter(BEAM.mirrored), clearEnd = Math.max(end, 2 * FLOOR - OUTLET[1]);
        line(at(FLOOR), at(end), 0.085, BEAM.middle, BEAM.glow, [80, 0.36, 0.115 + 0.05 * pulse, isTall ? 0.06 : 0.12]);
        line(at(FLOOR), at(clearEnd), 0.075, middle, glow, [115, 0.40, 0.92 * up, 0.50 * up]);
        if (clearEnd > end) {
          line(at(clearEnd), at(Math.max(end, clearEnd - 0.14)), 0.075, middle, glow, [115, 0.40, 0.50 * up, 0]);
        }
      }
    }
    if (fire > 0) { // the glow around the ruby, over everything
      const z = RUBY.z + 0.06;
      gl.disable(gl.DEPTH_TEST);
      line([0, 0, z], [0, 1e-4, z], 0.50, [0, 0, 0], RUBY_GLOW, [1, 0.26 * fire, 1, 1]);
      gl.enable(gl.DEPTH_TEST);
    }
    gl.depthMask(true);
    gl.disable(gl.BLEND);
  }

  return { gl, resize, render, dispose: () => gl.getExtension('WEBGL_lose_context')?.loseContext() };
}
