// Where everything is inside the engine, once for a wide and once for a tall
// picture. set.js builds the solid shapes from it; scenes.js, lights.js and
// words.js need the same places for what moves and shines.
//
// The set is seen from the front, like a board: x to the right, y up, z
// towards the reader. The axis of the ruby is x = y = 0, and most plates have
// their face near z = 0. The unit is such that the ruby has a radius of 0.186
// (camera.js, RUBY).
import { MATERIAL } from '../engine/paint.js';

const { pipe: COPPER_PIPE, rubber: HOSE } = MATERIAL;

/**
 * The studio and the engine have a unit of their own (engine/engine.js): a
 * point P of this set is there at P * scale + (0, 0, z), and the ruby then
 * has the size and the place that it has on the engine.
 */
export const STUDIO = { scale: 1.1398, z: 0.2696 };

/** The parts that move by themselves: three flaps from `flap` on, and six wheels from `wheel` on */
export const PART = { still: 0, rotor: 1, gauge: 2, hand: 3, flap: 4, wheel: 7, count: 13 };

/**
 * What the last number of a vertex says here (engine/mesh.js, VERTEX), beside
 * 0 and 1. From `groove` on, the map of heights leaves the vertices out.
 */
export const SURFACE = {
  turned: 3,    // the front of a gear, with the fine circles of a lathe
  dial: 4,      // the dial of the gauge and its hand, which have a light of their own
  groove: 5,    // a panel line or a word on a panel
  late: 6,      // in the dark until the third scene
  title: 7,     // the panel behind the title, which stays in the shade
};

/** The teeth of the gear around the ruby and of the one around the gauge, which mesh */
export const TEETH = { ruby: 48, gauge: 42 };

/** The glass tubes: the height of their axis, and their radius */
export const TUBE = { z: 0.104, radius: 0.062 };
/** From the end of a tube to the middle of its sign */
export const TO_SIGN = 0.095;

/** The flaps hang on hinges at this height above the panels. */
export const HINGE_Z = 0.110;
/** The height of a flap */
export const flapHeight = ({ width }) => width * 0.55;

/**
 * The scale of the gauge: the direction of its zero in degrees, how far it
 * goes around clockwise, and where the mark of the limit is on it, 0 to 1
 */
export const SCALE = { zero: 216, sweep: 252, limit: 0.72 };

/** The lines of the list of tools, the heading first: their middles, as shares of its height from above */
export const LIST_ROWS = [0.135, 0.370, 0.605, 0.840];

// The tubes come out of the ring around the ruby: their direction in degrees,
// the distance of their end from the axis, the word on the sign there, where
// straps hold them, and how far the girder below them goes on beyond their
// end. Requests come in through `entry`.
//
// The panels: `outline`; `tilt`, how far they lean around x and y, in
// degrees, so that the light breaks at their joints; `bolts`, the corners
// with a bolt, counted along the outline (backwards if it goes clockwise);
// `grooves`, the panel lines; `isTrimmed` for a thin gold line around the
// upper plate; `word`: its middle and its height; and what solids.js, panel,
// says of `z`, `crown`, `isShade` and `surface`.
//
// The pipes: [material, radius, the four points of their curve]
// The wheels: [x, y, z, radius, teeth, turn]
// The flaps: `scenes` counts those in which they fall. Two can hang on one hinge.
export const PLACES = {
  wide: {
    tubes: {
      entry: { angle: 180, length: 1.42, sign: 'agent', straps: [0.905, 1.170], beyond: 2.05 },
      modelA: { angle: 30, length: 1.06, sign: 'model-a', straps: [0.755], beyond: 1.05 },
      modelB: { angle: -30, length: 1.06, sign: 'model-b', straps: [0.755], beyond: 1.05 },
      mcp: { angle: -90, length: 1.12, sign: 'MCP', straps: [0.655], beyond: 0.42 },
    },
    /** The height of the letters on the signs */
    signEm: 0.052,
    panels: [
      // At the upper left, above, at the upper right, at the right and below it
      {
        outline: [[-3.40, 0.19], [-1.50, 0.19], [-1.50, 0.56], [-1.66, 0.74], [-3.40, 0.74]],
        tilt: [1.2, -1.4], bolts: [1, 2],
        grooves: [[[-3.35, 0.44], [-1.72, 0.44], [-1.66, 0.38], [-1.54, 0.38]]],
      },
      {
        outline: [[-1.46, 0.19], [-1.08, 0.19], [-1.00, 0.27], [-1.00, 0.50], [-1.18, 0.74], [-1.46, 0.74]],
        isTrimmed: true, tilt: [-1.0, 1.6], bolts: [0, 2, 4, 5],
        grooves: [
          [[-1.42, 0.45], [-1.26, 0.45], [-1.19, 0.52], [-1.19, 0.62], [-1.27, 0.70]], [[-1.19, 0.56], [-1.05, 0.56]],
        ],
        word: { name: 'access', x: -1.232, y: 0.338, height: 0.092 },
      },
      {
        outline: [[-0.40, 0.70], [-0.08, 0.66], [0.22, 0.72], [0.22, 1.12], [-0.40, 1.12]],
        isTrimmed: true, tilt: [1.6, 0.8], bolts: [0, 2],
        grooves: [[[-0.36, 0.86], [-0.14, 0.86], [-0.08, 0.80], [0.18, 0.80]]],
      },
      {
        outline: [[0.62, 0.64], [1.02, 0.88], [1.02, 1.20], [0.42, 1.20], [0.42, 0.78]],
        tilt: [-1.2, -1.0], bolts: [0, 1, 4],
        grooves: [[[0.46, 0.92], [0.66, 0.92], [0.78, 1.00], [0.98, 1.00]]],
      },
      {
        outline: [[1.03, -0.36], [1.40, -0.36], [1.40, 0.36], [1.03, 0.36], [0.96, 0.24], [0.96, -0.24]],
        isTrimmed: true, tilt: [0.6, 1.8], bolts: [0, 3],
        grooves: [[[1.00, 0.10], [1.14, 0.10], [1.20, 0.04], [1.36, 0.04]], [[1.14, 0.10], [1.14, 0.32]]],
        word: { name: 'log', x: 1.150, y: -0.222, height: 0.092 },
      },
      {
        outline: [[1.02, -0.78], [1.52, -0.54], [1.52, -1.20], [1.02, -1.20]],
        tilt: [-1.0, 1.2], bolts: [0],
        grooves: [[[1.06, -0.96], [1.20, -0.96], [1.26, -0.90], [1.36, -0.90]]],
      },
      {
        outline: [[1.58, -0.50], [2.90, -0.50], [2.90, -1.20], [1.58, -1.20]],
        isTrimmed: true, tilt: [1.0, -1.2], bolts: [0, 3],
        grooves: [[[1.62, -0.84], [1.90, -0.84], [1.98, -0.76], [2.60, -0.76]]],
      },
      {
        outline: [[1.46, -0.36], [2.90, -0.36], [2.90, 0.40], [1.58, 0.40], [1.46, 0.28]],
        isTrimmed: true, tilt: [-0.8, -1.4], bolts: [0, 3],
        grooves: [[[1.50, 0.02], [1.72, 0.02], [1.80, 0.10], [2.60, 0.10]]],
      },
      {
        outline: [[0.80, -1.30], [2.90, -1.30], [2.90, -2.40], [0.80, -2.40]],
        isTrimmed: true, tilt: [1.2, 1.0], bolts: [3],
        grooves: [[[0.84, -1.62], [1.08, -1.62], [1.16, -1.54], [1.56, -1.54]]],
      },
      // At the lower left of the ruby, and the two behind the title
      {
        outline: [[-0.50, -0.60], [-0.17, -0.66], [-0.17, -1.06], [-0.60, -1.06], [-0.60, -0.70]],
        tilt: [0.8, 1.4], bolts: [0, 1],
        grooves: [[[-0.56, -0.88], [-0.44, -0.88], [-0.38, -0.82], [-0.21, -0.82]]],
      },
      {
        outline: [
          [-3.40, -0.415], [-0.94, -0.415], [-0.80, -0.53], [-0.80, -0.70], [-0.70, -0.80], [-0.70, -0.905],
          [-3.40, -0.905],
        ],
        surface: SURFACE.late, isTrimmed: true, z: -0.030, crown: 0.13, tilt: [0.4, 2.6], bolts: [1, 5],
        grooves: [[[-3.35, -0.64], [-1.42, -0.64], [-1.34, -0.72], [-1.34, -0.86]], [[-1.38, -0.68], [-0.86, -0.68]]],
      },
      {
        outline: [[-3.40, -1.055], [-1.16, -1.055], [-1.09, -1.125], [-0.62, -1.125], [-0.62, -2.45], [-3.40, -2.45]],
        isShade: true, surface: SURFACE.title, z: -0.040, crown: 0.10,
        grooves: [[[-3.40, -1.50], [-1.02, -1.50], [-0.95, -1.57], [-0.64, -1.57]]],
      },
    ],
    pipes: [
      [COPPER_PIPE, 0.034, [-1.20, 0.98, -0.16], [-0.94, 0.62, -0.10], [-0.70, 0.40, -0.06], [-0.44, 0.92, -0.14]],
      [COPPER_PIPE, 0.030, [0.30, 0.98, -0.18], [0.36, 0.62, -0.10], [0.62, 0.44, -0.10], [1.10, 0.52, -0.16]],
      [COPPER_PIPE, 0.034, [0.52, -0.40, -0.12], [0.64, -0.78, -0.06], [0.90, -0.90, -0.08], [1.08, -1.46, -0.16]],
      [
        COPPER_PIPE, 0.032,
        [-3.40, -0.262, -0.085], [-1.40, -0.262, -0.085], [-0.90, -0.200, -0.085], [-0.30, -0.36, -0.20],
      ],
      [HOSE, 0.017, [-3.40, -0.352, -0.075], [-1.40, -0.352, -0.075], [-0.72, -0.300, -0.075], [-0.46, -0.76, -0.13]],
      [HOSE, 0.0155, [-0.37, 0.73, 0.03], [-0.52, 0.62, 0.30], [-0.88, 0.66, 0.30], [-1.03, 0.46, 0.03]],
      [HOSE, 0.0155, [0.58, -0.50, -0.02], [0.72, -0.60, 0.05], [0.82, -0.86, 0.06], [1.05, -0.90, 0.02]],
    ],
    /** One more pipe, above the title: it stays in the dark until the third scene */
    latePipe: [
      0.030, [-3.40, -0.980, -0.030], [-1.70, -0.980, -0.030], [-1.00, -0.980, -0.030], [-0.50, -1.02, -0.110],
    ],
    wheels: [
      [-0.985, 0.355, -0.115, 0.250, 40], [-0.745, 0.655, -0.150, 0.155, 24, 0.13],
      [0.800, 0.545, -0.130, 0.185, 30, 0.05], [0.760, -0.545, -0.120, 0.215, 34, 0.09],
      [1.030, -0.760, -0.150, 0.150, 24, 0.02], [-0.735, -0.10, -0.16, 0.16, 26],
    ],
    gauge: { x: 0.622, y: 0, radius: 0.292 },
    flaps: [
      { status: '403', x: -0.642, y: 0.455, width: 0.56, scenes: [0, 2] },
      { status: '429', x: -0.642, y: 0.455, width: 0.56, scenes: [1] },
    ],
    list: { x: 0.430, y: -0.800, width: 0.500, height: 0.370, em: 0.050 },
    /** The upper edge of the red cover, with which the third act starts */
    redCover: [
      [-0.62, -1.44], [-0.30, -1.44], [-0.20, -1.36], [0.20, -1.36], [0.30, -1.44], [0.66, -1.44], [0.66, -2.40],
      [-0.62, -2.40],
    ],
    /** Where light and shade are baked: the middle and half of the side of a square */
    baked: { x: -0.25, y: -0.60, half: 2.55 },
    /** What the map of heights shows: the lower left corner, the width and the height */
    heights: [-1.95, -2.35, 3.45, 3.60],
  },
  tall: {
    tubes: {
      entry: { angle: 90, length: 0.97, sign: 'agent', straps: [0.655], beyond: 1.05 },
      modelA: { angle: -15, length: 0.632, sign: 'model-a', straps: [], beyond: 1.05 },
      modelB: { angle: -54, length: 0.86, sign: 'model-b', straps: [0.655], beyond: 1.05 },
      mcp: { angle: -90, length: 0.985, sign: 'MCP', straps: [0.655], beyond: 0.42 },
    },
    signEm: 0.072,
    panels: [
      // At the left, at the upper left, at the upper right, at the right and below it
      {
        outline: [[-1.05, 0.12], [-0.66, 0.12], [-0.57, 0.22], [-0.45, 0.44], [-0.45, 0.62], [-1.05, 0.62]],
        isTrimmed: true, tilt: [1.2, -1.4], bolts: [1],
        grooves: [[[-1.02, 0.36], [-0.80, 0.36], [-0.74, 0.42], [-0.56, 0.42]]],
        word: { name: 'log', x: -0.572, y: 0.510, height: 0.092 },
      },
      {
        outline: [[-1.05, 0.95], [-0.58, 0.95], [-0.38, 1.13], [-0.38, 1.60], [-1.05, 1.60]],
        isTrimmed: true, tilt: [-1.0, 1.2], bolts: [1, 2],
        grooves: [[[-1.02, 1.22], [-0.74, 1.22], [-0.66, 1.30], [-0.42, 1.30]]],
        word: { name: 'access', x: -0.522, y: 1.215, height: 0.092 },
      },
      {
        outline: [[0.52, 0.92], [1.20, 0.92], [1.20, 1.60], [0.24, 1.60], [0.24, 1.20]],
        isTrimmed: true, tilt: [-1.2, -1.0], bolts: [0, 4],
        grooves: [[[0.28, 1.32], [0.56, 1.32], [0.64, 1.24], [1.16, 1.24]]],
      },
      {
        outline: [[0.68, 0.06], [1.20, 0.06], [1.20, 0.60], [0.74, 0.60], [0.62, 0.48], [0.62, 0.16]],
        tilt: [0.6, 1.8], bolts: [0, 4],
        grooves: [[[0.66, 0.34], [0.80, 0.34], [0.86, 0.28], [1.16, 0.28]]],
      },
      {
        outline: [[0.70, -0.42], [1.20, -0.42], [1.20, -0.86], [0.80, -0.86], [0.66, -0.62]],
        tilt: [-0.8, 1.4], bolts: [0, 3],
        grooves: [[[0.74, -0.58], [0.90, -0.58], [0.96, -0.64], [1.16, -0.64]]],
      },
      // The two behind the title
      {
        outline: [[-1.30, -0.72], [-0.76, -0.72], [-0.62, -0.86], [-0.16, -0.86], [-0.16, -2.10], [-1.30, -2.10]],
        isShade: true, z: -0.040, crown: 0.10,
        grooves: [[[-1.30, -1.24], [-0.66, -1.24], [-0.58, -1.32], [-0.18, -1.32]]],
      },
      {
        outline: [[1.30, -0.94], [1.30, -2.10], [0.16, -2.10], [0.16, -1.06], [0.76, -1.06], [0.86, -0.94]],
        isShade: true, z: -0.040, crown: 0.10,
        grooves: [[[1.30, -1.28], [0.76, -1.28], [0.68, -1.36], [0.18, -1.36]]],
      },
    ],
    pipes: [
      [COPPER_PIPE, 0.032, [-0.24, 1.66, -0.16], [-0.27, 1.20, -0.12], [-0.27, 0.80, -0.17], [-0.24, 0.40, -0.20]],
      [COPPER_PIPE, 0.030, [1.10, 0.62, -0.16], [0.90, 0.86, -0.12], [0.62, 1.04, -0.12], [0.16, 1.06, -0.16]],
      [
        COPPER_PIPE, 0.030,
        [-0.96, -0.10, -0.14], [-1.00, -0.50, -0.10], [-0.72, -0.86, -0.10], [-0.30, -0.66, -0.14],
      ],
      [HOSE, 0.0155, [0.60, 0.02, 0.03], [0.74, 0.02, 0.14], [0.84, 0.10, 0.12], [0.86, 0.20, 0.03]],
    ],
    wheels: [
      [0.420, 0.760, -0.130, 0.230, 36], [0.74, 0.98, -0.160, 0.155, 24, 0.13],
      [-0.30, 0.92, -0.150, 0.170, 28, 0.05], [0.68, -0.72, -0.140, 0.190, 30, 0.09],
      [-0.86, -0.02, -0.150, 0.190, 30, 0.02],
    ],
    gauge: { x: -0.482, y: -0.322, radius: 0.250 },
    flaps: [
      { status: '403', x: 0.420, y: 0.690, width: 0.56, scenes: [0] },
      { status: '429', x: -0.420, y: 0.690, width: 0.56, scenes: [1] },
      { status: '403', x: -0.420, y: 0.690, width: 0.56, scenes: [2] },
    ],
    list: { x: -0.540, y: -0.930, width: 0.660, height: 0.470, em: 0.075 },
    redCover: [
      [-0.62, -1.31], [-0.30, -1.31], [-0.20, -1.23], [0.20, -1.23], [0.30, -1.31], [0.70, -1.31], [0.70, -2.40],
      [-0.62, -2.40],
    ],
    baked: { x: 0, y: -0.35, half: 2.55 },
    heights: [-1.15, -2.35, 2.45, 4.0],
  },
};

const DEGREES = Math.PI / 180;
/** The point at the distance `radius` from the axis, in the direction `angle` (radians) */
export const polar = (radius, angle) => [radius * Math.cos(angle), radius * Math.sin(angle)];
/** The direction of a tube in radians */
export const directionOf = ({ angle }) => angle * DEGREES;
/** The point on the axis of a tube at this distance from that of the ruby */
export const inTube = (tube, distance) => [...polar(distance, directionOf(tube)), TUBE.z];
/** The middle of the sign at the end of a tube: x and y */
export const signOf = (tube) => polar(tube.length + TO_SIGN, directionOf(tube));
