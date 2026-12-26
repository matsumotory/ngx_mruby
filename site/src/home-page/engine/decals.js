// The panel lines, rivets and words on the machine, drawn on one sheet. The
// three components of the sheet are not colors but amounts: red is the first
// ink of the paint scheme, green the second one, and blue the depth of a
// groove. A second, small sheet holds the brightness that an airbrush leaves
// on each plate. The words are terms of ngx_mruby and nginx only.
//
// This file also has the outlines of the plates, because the drawing and the
// solid shape (engine.js) need the same ones. Lengths are in the unit of the
// engine, y pointing outwards on the plates of a cylinder.

import { polygon } from './mesh.js';

// ---- Shapes that the drawing and the solid share ----

/**
 * The eight petals of the cover over the ruby. A petal turns around a hinge
 * at the distance `hinge` from the axis and reaches inwards to `tip`, `length`
 * long; closed, it leans by `tilt` (radians). `gap` is left between two.
 */
export const PETAL = { hinge: 0.548, tip: 0.3385, length: 0.2275, tilt: 0.40, gap: 0.0055 };

/**
 * The gold ring around the ruby, on the engine and in the mechanism. All
 * lengths are multiples of the radius of the ruby. A profile lists [distance
 * from the axis, height towards the reader, brightness, joined smoothly to the
 * point before], from the outside inwards; the height counts from the girdle
 * of the stone.
 *   rim    the polished outer edge
 *   band   a step lower and matte, with the engraved words
 *   lip    the polished inner edge, down to the seat of the stone
 */
export const RING = {
  rim: [
    [1.550, 0.250, 0.4], [1.550, 0.392, 1], [1.541, 0.420, 1, 1], [1.525, 0.434, 1, 1], [1.503, 0.436, 1],
    [1.496, 0.430, 1, 1], [1.494, 0.404, 0.3, 1],
  ],
  band: [[1.494, 0.410, 0.35], [1.466, 0.414, 1], [1.340, 0.427, 1, 1], [1.214, 0.437, 1, 1], [1.188, 0.438, 0.40]],
  lip: [
    [1.188, 0.424, 0.3], [1.186, 0.452, 1], [1.178, 0.460, 1, 1], [1.160, 0.460, 1, 1], [1.142, 0.446, 1, 1],
    [1.124, 0.405, 0.8, 1], [1.094, 0.245, 0.2, 1],
  ],
  // The words stand on a circle with the radius `radius`: `top` around twelve
  // o'clock with its feet to the center, `bottom` around six o'clock with its
  // feet outwards, so that both read from left to right. `cap` is the height
  // of a capital, `em` the font size (cap / 0.70), `track` the space between
  // letters in em, and `drop` how far the feet are from the circle, in cap.
  words: {
    top: 'RUBY INSIDE NGINX', bottom: 'mruby',
    radius: 1.341, cap: 0.170, em: 0.2429, track: 0.20, drop: [0.5, 0.386],
  },
  // Two thin grooves along the band, and a small diamond at nine and at three
  // o'clock, from its center to its corner
  grooves: [1.198, 1.484],
  diamond: 0.0495,
};
const RUBY_RADIUS = 0.212; // as RUBY.radius in engine.js
const BAND_RADIUS = RING.words.radius * RUBY_RADIUS;
/** The band of the ring, unrolled: x starts at nine o'clock and goes clockwise. */
export const BAND_LENGTH = 2 * Math.PI * BAND_RADIUS;

const petalOutline = () => {
  const { hinge, tip, length, gap } = PETAL, slope = Math.tan(Math.PI / 8), cut = 0.034;
  const outer = hinge * slope - gap, inner = tip * slope - gap;
  return [
    [-inner, -length], [inner, -length], [outer - cut * slope, -cut],
    [outer - cut, 0], [-outer + cut, 0], [-outer + cut * slope, -cut],
  ];
};
/** The outlines of the plates */
export const OUTLINES = {
  // In front of a cylinder head, two plates on each other
  front: [
    [-0.20, 0], [0.20, 0], [0.315, 0.105], [0.405, 0.30], [0.405, 0.405],
    [0.335, 0.475], [-0.335, 0.475], [-0.405, 0.405], [-0.405, 0.30], [-0.315, 0.105],
  ],
  face: [
    [-0.155, 0.045], [0.155, 0.045], [0.255, 0.135], [0.335, 0.31], [0.335, 0.375], [0.283, 0.427], [0.125, 0.427],
    [0.085, 0.387], [-0.085, 0.387], [-0.125, 0.427], [-0.283, 0.427], [-0.335, 0.375], [-0.335, 0.31], [-0.255, 0.135],
  ],
  // At its two sides
  cheek: [
    [-0.27, 0.03], [-0.21, -0.03], [0.17, -0.03], [0.285, 0.085],
    [0.285, 0.36], [0.195, 0.45], [-0.15, 0.45], [-0.27, 0.33],
  ],
  // On its top
  rocker: [
    [-0.125, -0.27], [0.125, -0.27], [0.15, -0.245], [0.15, 0.19],
    [0.095, 0.27], [-0.095, 0.27], [-0.15, 0.19], [-0.15, -0.245],
  ],
  petal: petalOutline(),
};

// ---- The places on the sheet ----

/** The width and height of the sheet in pixels */
export const SHEET = 2048;
const AIR_SHEET = SHEET / 4;

const bounds = (outline, margin) => {
  const x = outline.map((p) => p[0]), y = outline.map((p) => p[1]);
  return [Math.min(...x) - margin, Math.min(...y) - margin, Math.max(...x) + margin, Math.max(...y) + margin];
};
const DIAL = 0.53; // half of the plate under the cover
const numbered = (name, numbers, box, scale) => numbers.map((i) => [name + i, box, scale]);
/**
 * Every drawing: { x, y, width, height } in pixels, `box` [x0, y0, x1, y1] in
 * the unit of the engine, and `scale`, the pixels per unit. They stand in
 * rows, in this order. face4 is the head of the second engine behind the
 * first one.
 */
export const CELLS = {};
{
  let x = 4, y = 4, row = 0;
  for (const [name, box, scale] of [
    ...numbered('face', [0, 1, 2, 3], bounds(OUTLINES.face, 0.012), 640),
    ['front', bounds(OUTLINES.front, 0.012), 640],
    ...numbered('cheek', [0, 1], bounds(OUTLINES.cheek, 0.012), 640),
    ...numbered('face', [4], bounds(OUTLINES.face, 0.012), 640),
    ...numbered('petal', [0, 1, 2, 3, 4, 5, 6, 7], bounds(OUTLINES.petal, 0.008), 1080),
    ['dial', [-DIAL, -DIAL, DIAL, DIAL], 700],
    ...numbered('rocker', [0, 1, 2, 3], bounds(OUTLINES.rocker, 0.012), 620),
    ['band', [-0.02, -0.036, BAND_LENGTH + 0.02, 0.036], 1114],
  ]) {
    const width = Math.ceil((box[2] - box[0]) * scale), height = Math.ceil((box[3] - box[1]) * scale);
    if (x + width + 4 > SHEET) {
      x = 4;
      y += row + 6;
      row = 0;
    }
    CELLS[name] = { x, y, width, height, scale, box };
    x += width + 6;
    row = Math.max(row, height);
  }
}
/** From a point on a plate to its place on the sheet, 0 to 1 */
export const placeOn = (name) => {
  const { x: left, y: top, box, scale } = CELLS[name];
  return (x, y) => [(left + (x - box[0]) * scale) / SHEET, (top + (box[3] - y) * scale) / SHEET];
};
/** The way from one drawing to another of the same size, 0 to 1 */
export const wayTo = (from, to) => [(CELLS[to].x - CELLS[from].x) / SHEET, (CELLS[to].y - CELLS[from].y) / SHEET];

// ---- The pen ----

export const FONT = '"Barlow Condensed","DIN Condensed","Avenir Next Condensed","Arial Narrow",system-ui,sans-serif';
/** A color of the sheet from its three amounts, 0 to 255 */
const amounts = (first, second, groove) => `rgb(${first}, ${second}, ${groove})`;
const FIRST = amounts(255, 0, 0), SECOND = amounts(0, 255, 0), GROOVE = amounts(0, 0, 255);
// A groove has a soft edge: a wide line, and a thinner one on it.
const GROOVE_EDGE = amounts(0, 0, 88), GROOVE_FLOOR = amounts(0, 0, 167);
const RIVET = amounts(176, 0, 0);
/** A gray of the second sheet, 0 to 1 */
const brightness = (share) => {
  const value = Math.round(share * 255);
  return `rgb(${value}, ${value}, ${value})`;
};
// How strongly small things are printed. Words that are meant to be read have
// 1; notes, marks and scales stay in the background until one comes near.
const NOTE = 0.38, MARK = 0.46;
const UPSIDE_DOWN = { turn: Math.PI };

function sheetOf(size, color) {
  const canvas = document.createElement('canvas'), context = canvas.getContext('2d');
  canvas.width = canvas.height = size;
  context.fillStyle = color;
  context.fillRect(0, 0, size, size);
  return context;
}

/** Draws in one cell of the two sheets, in the unit of the engine. */
class Pen {
  constructor(ink, air, name) {
    this.cell = CELLS[name];
    this.ink = ink;
    this.air = air;
  }
  x(x) { return this.cell.x + (x - this.cell.box[0]) * this.cell.scale; }
  y(y) { return this.cell.y + (this.cell.box[3] - y) * this.cell.scale; }
  path(points, closed = false, context = this.ink, scale = 1) {
    context.beginPath();
    points.forEach(([x, y], i) => context[i ? 'lineTo' : 'moveTo'](this.x(x) * scale, this.y(y) * scale));
    if (closed) context.closePath();
  }
  stroke(color, width) {
    this.ink.strokeStyle = color;
    this.ink.lineWidth = width * this.cell.scale;
    this.ink.stroke();
  }
  /** Runs `draw` with ink that covers only a part. */
  faint(strength, draw) {
    this.ink.globalAlpha = strength;
    draw();
    this.ink.globalAlpha = 1;
  }

  /** Panel lines, equally wide on every plate */
  grooves(...lines) {
    this.ink.lineJoin = 'miter';
    this.ink.lineCap = 'butt';
    for (const line of lines) {
      this.path(line);
      this.stroke(GROOVE_EDGE, 0.0094);
      this.stroke(GROOVE_FLOOR, 0.0056);
    }
  }
  arc(x, y, radius) {
    this.ink.beginPath();
    this.ink.arc(this.x(x), this.y(y), radius * this.cell.scale, 0, 7);
  }
  roundGroove(x, y, radius, width = 0.0062) {
    this.arc(x, y, radius);
    this.stroke(GROOVE_EDGE, width * 1.5);
    this.stroke(GROOVE_FLOOR, width * 0.9);
  }
  rivets(...places) {
    for (const [x, y, radius = 0.0075] of places) {
      this.arc(x, y, radius);
      this.stroke(GROOVE, 0.004);
      this.arc(x, y, radius * 0.8);
      this.ink.fillStyle = RIVET;
      this.ink.fill();
    }
  }
  fill(points, ink = FIRST, strength = 1) {
    this.faint(strength, () => {
      this.ink.fillStyle = ink;
      this.path(points, true);
      this.ink.fill();
    });
  }
  bar(x, y, width, height, ink = FIRST, strength = MARK) {
    this.faint(strength, () => {
      const { scale } = this.cell;
      this.ink.fillStyle = ink;
      this.ink.fillRect(this.x(x), this.y(y + height), width * scale, height * scale);
    });
  }
  frame(points, ink, width, strength) {
    this.faint(strength, () => {
      this.path(points, true);
      this.stroke(ink, width);
    });
  }
  circle(x, y, radius, ink = FIRST, width = 0.0034, strength = MARK) {
    this.faint(strength, () => {
      this.arc(x, y, radius);
      this.stroke(ink, width);
    });
  }
  /** A small circle and three lines: from afar a pattern, near by a hint of the size */
  mark(x, y, ink = FIRST, toTheLeft = false) {
    this.circle(x, y, 0.0070, ink, 0.0019);
    for (const [dy, width] of [[0.0052, 0.021], [0.0004, 0.014], [-0.0044, 0.018]]) {
      this.bar(toTheLeft ? x - 0.012 - width : x + 0.012, y + (toTheLeft ? -dy : dy) - 0.0010, width, 0.0020, ink);
    }
  }
  /** A triangle and two lines, for the plates that all four cylinders share: no way up looks like a digit */
  tick(x, y, ink = FIRST) {
    this.fill([[x - 0.0065, y - 0.0050], [x + 0.0065, y - 0.0050], [x, y + 0.0062]], ink, MARK);
    this.bar(x + 0.0125, y + 0.0014, 0.020, 0.0020, ink);
    this.bar(x + 0.0125, y - 0.0040, 0.013, 0.0020, ink);
  }
  /** Words with capitals of the height `cap`. `track` is the space between letters, in em. */
  words(text, x, y, cap, { ink = FIRST, track = 0.04, align = 'left', turn = 0, strength = 1 } = {}) {
    const { ink: context, cell: { scale } } = this;
    context.save();
    context.translate(this.x(x), this.y(y));
    if (turn) context.rotate(-turn);
    context.font = `600 ${cap * scale / 0.70}px ${FONT}`;
    if ('letterSpacing' in context) context.letterSpacing = `${track * cap * scale / 0.7}px`;
    context.textAlign = align;
    context.globalAlpha = strength;
    context.fillStyle = ink;
    context.fillText(text, 0, 0);
    context.restore();
  }
  /** Words that are engraved and filled with ink */
  engrave(text, x, y, cap, options) {
    this.words(text, x, y, cap, options);
    this.words(text, x, y, cap, { ...options, ink: GROOVE });
  }
  /** A small note that sinks into the color of the plate */
  note(text, x, y, cap, options) {
    this.words(text, x, y, cap, { track: 0.10, strength: NOTE, ...options });
  }
  /**
   * The paint of the areas, bright in their middle: `dark` is the brightness
   * at the edge, `middle` the share of the area that is bright, and `blur` the
   * width of the way between them.
   */
  spray(areas, { dark, middle = 0.62, blur }) {
    const { air, cell } = this, scale = AIR_SHEET / SHEET, away = 4000;
    const box = [cell.x * scale, cell.y * scale, cell.width * scale, cell.height * scale];
    air.save();
    air.beginPath();
    air.rect(...box);
    air.clip();
    air.fillStyle = brightness(dark);
    air.fillRect(...box);
    for (const area of areas) {
      const share = area.length, center = area.reduce(([x, y], p) => [x + p[0] / share, y + p[1] / share], [0, 0]);
      const bright = area.map(([x, y]) => [center[0] + (x - center[0]) * middle, center[1] + (y - center[1]) * middle]);
      air.save();
      this.path(area, true, air, scale);
      air.clip();
      // Only the shadow of the bright part falls into the picture.
      air.shadowColor = air.fillStyle = brightness(1);
      air.shadowBlur = blur * cell.scale * scale * 2;
      air.shadowOffsetX = away;
      air.translate(-away, 0);
      this.path(bright, true, air, scale);
      air.fill();
      air.fill();
      air.restore();
    }
    air.restore();
  }
}

// ---- The drawings ----

// The words on the four heads, in the order of the cylinders (engine.js):
// upper left, upper right, lower left, lower right. The lower two are read
// from the other side, so their words are upside down on the plate. The last
// one is the head of the second engine: it is far away and out of focus, so
// its number is larger, and about as large on the screen as the first one.
const HEADS = [
  (pen) => {
    pen.words('ngx_mruby', -0.268, 0.300, 0.057, { ink: SECOND, track: 0.02 });
    pen.words('WORKER 1', -0.266, 0.222, 0.045, { track: 0.06 }); // one engine is one worker of nginx
    pen.note('mrb_state / worker process', -0.148, 0.181, 0.0125, { track: 0.08 });
    pen.note('mruby_access_handler', -0.030, 0.102, 0.0130, { track: 0.08 });
  },
  (pen) => {
    pen.words('HTTP/2', -0.268, 0.300, 0.046, { ink: SECOND });
    pen.words('HTTP/3', -0.268, 0.236, 0.046, { ink: SECOND });
    pen.note('event loop', -0.056, 0.322, 0.0145);
    pen.note('Nginx::Async', -0.056, 0.262, 0.0145);
    pen.note('NGX_OK', -0.030, 0.102, 0.0130);
  },
  (pen) => {
    pen.words('STREAM', 0.092, 0.318, 0.052, { ink: SECOND, ...UPSIDE_DOWN });
    pen.note('worker process', 0.090, 0.244, 0.0145, UPSIDE_DOWN);
    pen.note('NGX_DECLINED', 0.150, 0.114, 0.0130, { track: 0.08, ...UPSIDE_DOWN });
  },
  (pen) => {
    pen.words('event loop', 0.098, 0.318, 0.050, { ink: SECOND, ...UPSIDE_DOWN });
    pen.note('Nginx::Async', 0.096, 0.244, 0.0145, UPSIDE_DOWN);
    pen.note('MIT', 0.150, 0.114, 0.0130, { track: 0.12, ...UPSIDE_DOWN });
    pen.mark(0.106, 0.1185, SECOND, true);
  },
  (pen) => {
    pen.words('ngx_mruby', -0.268, 0.336, 0.040, { ink: SECOND, track: 0.02 });
    pen.words('WORKER 2', -0.290, 0.222, 0.084, { track: 0.02 });
    pen.note('mrb_state / worker process', -0.148, 0.181, 0.0125, { track: 0.08 });
  },
];

function drawHead(pen, head) {
  const isFirstEngine = head < 4, upright = head < 2 || head > 3;
  // Two panel lines part the plate into its middle and its two shoulders.
  pen.spray([
    [
      [-0.335, 0.205], [-0.205, 0.205], [-0.165, 0.165], [0.165, 0.165], [0.205, 0.205], [0.335, 0.205],
      [0.335, 0.268], [0.150, 0.268], [0.118, 0.300], [0.118, 0.427], [-0.283, 0.427], [-0.335, 0.375],
    ],
    [[0.118, 0.300], [0.150, 0.268], [0.335, 0.268], [0.335, 0.375], [0.283, 0.427], [0.118, 0.427]],
    [
      [-0.155, 0.045], [0.155, 0.045], [0.255, 0.135], [0.290, 0.205], [0.205, 0.205], [0.165, 0.165],
      [-0.165, 0.165], [-0.205, 0.205], [-0.290, 0.205], [-0.255, 0.135],
    ],
  ], { blur: 0.075, dark: 0.26 });
  pen.grooves([[-0.340, 0.205], [-0.205, 0.205], [-0.165, 0.165], [0.165, 0.165], [0.205, 0.205], [0.340, 0.205]]);
  if (isFirstEngine) pen.grooves([[0.118, 0.430], [0.118, 0.300], [0.150, 0.268], [0.340, 0.268]]);
  pen.grooves([[-0.050, 0.165], [-0.050, 0.040]]);
  pen.rivets([-0.128, 0.068], [0.128, 0.068], [0.306, 0.228], [-0.306, 0.228]);
  HEADS[head](pen);

  // The right shoulder: the plate of the inlet, and slanted stripes
  if (isFirstEngine) {
    const at = upright ? [0.160, 0.366] : [0.276, 0.391];
    pen.words('INLET', ...at, 0.0250, { track: 0.14, strength: 0.55, ...(upright ? {} : UPSIDE_DOWN) });
  }
  for (let i = 0; i < 7; i++) {
    const x = 0.160 + i * 0.0168, y = isFirstEngine ? 0.316 : 0.366;
    pen.fill([[x, y], [x + 0.0085, y], [x + 0.0215, y + 0.020], [x + 0.013, y + 0.020]], SECOND, 0.70);
  }
  // The left shoulder and the middle: signs, bars and a small label
  pen.circle(-0.226, 0.148, 0.0125);
  pen.bar(-0.2315, 0.1465, 0.011, 0.003);
  pen.fill([[-0.196, 0.140], [-0.176, 0.140], [-0.186, 0.157]], SECOND, 0.70);
  pen.bar(-0.030, 0.082, 0.070, 0.0032);
  pen.bar(-0.030, 0.073, 0.048, 0.0032);
  pen.frame([[-0.128, 0.098], [-0.072, 0.098], [-0.072, 0.122], [-0.128, 0.122]], SECOND, 0.0028, 0.6);
  pen.bar(-0.121, 0.104, 0.042, 0.0026, SECOND, 0.6);
  pen.bar(-0.121, 0.112, 0.028, 0.0026, SECOND, 0.6);
  if (!upright) pen.mark(-0.268, 0.316, FIRST, true);
  if (head % 4) pen.mark(upright ? 0.062 : 0.096, 0.186, SECOND, !upright);
  pen.mark(upright ? -0.128 : -0.094, 0.148, FIRST, !upright);
  pen.circle(0.236, 0.236, 0.0110, SECOND, 0.0034, 0.6);
  pen.bar(upright ? 0.256 : 0.190, upright ? 0.240 : 0.231, 0.026, 0.0032);
  pen.bar(upright ? 0.256 : 0.198, upright ? 0.231 : 0.240, 0.018, 0.0032);
}

// The plate behind the head's face: only its edge shows
function drawFront(pen) {
  pen.spray([OUTLINES.front], { blur: 0.05, middle: 0.86, dark: 0.30 });
  pen.note('worker process', -0.346, 0.270, 0.0095, { turn: -1.137 });
  pen.note('Nginx::Async', 0.333, 0.262, 0.0100, { turn: 1.137 - Math.PI, track: 0.12 });
  pen.tick(-0.120, 0.022);
  pen.tick(0.088, 0.022);
  pen.bar(-0.030, 0.0205, 0.060, 0.0022, SECOND, 0.6);
  for (const side of [-1, 1]) {
    pen.grooves(
      [[side * 0.41, 0.352], [side * 0.345, 0.352]],
      [[side * 0.215, 0.0], [side * 0.215, 0.03], [side * 0.18, 0.05]],
    );
    pen.rivets([side * 0.374, 0.330, 0.006], [side * 0.374, 0.374, 0.006], [side * 0.262, 0.086, 0.006]);
  }
}

function drawCheek(pen, side) {
  pen.spray([
    [[-0.31, 0.03], [-0.25, -0.03], [0.17, -0.03], [0.30, 0.10], [0.30, 0.215], [-0.31, 0.215]],
    [[-0.31, 0.215], [0.30, 0.215], [0.30, 0.36], [0.20, 0.46], [-0.17, 0.46], [-0.31, 0.32]],
  ], { blur: 0.085, dark: 0.24 });
  pen.grooves(
    [[-0.32, 0.215], [-0.10, 0.215], [-0.06, 0.255], [0.12, 0.255], [0.16, 0.215], [0.31, 0.215]],
    [[0.10, 0.255], [0.10, 0.47]],
  );
  pen.rivets([-0.268, 0.300], [0.262, 0.352], [0.262, 0.112], [-0.268, 0.036], [0.150, -0.002]);
  for (let i = 0; i < 4; i++) pen.grooves([[-0.215 + i * 0.034, 0.045], [-0.180 + i * 0.034, 0.150]]);
  pen.words(['worker process', 'server_rewrite'][side], -0.20, 0.330, 0.030, { ink: SECOND, strength: 0.8 });
  pen.note(['Nginx::Async', 'event loop'][side], -0.20, 0.304, 0.0145, { track: 0.12 });
  pen.bar(0.02, 0.075, 0.10, 0.0034);
  pen.bar(0.02, 0.086, 0.075, 0.0034);
  pen.circle(0.185, 0.305, 0.0125);
  pen.note('403', 0.028, 0.110, 0.0225, { track: 0.04 });
  pen.fill([[0.180, 0.165], [0.215, 0.165], [0.1975, 0.195]], SECOND, 0.70);
  pen.tick(-0.235, 0.255);
  pen.tick(0.180, 0.402);
  pen.tick(-0.050, 0.180, SECOND);
}

function drawRocker(pen, cylinder) {
  pen.spray([
    [[-0.15, -0.27], [0.15, -0.27], [0.15, 0.09], [-0.15, 0.09]],
    [[-0.15, 0.09], [0.15, 0.09], [0.15, 0.27], [-0.15, 0.27]],
  ], { blur: 0.07, dark: 0.26 });
  pen.grooves([[-0.16, 0.09], [0.16, 0.09]]);
  pen.rivets([-0.115, 0.175], [0.115, 0.175], [-0.115, -0.235], [0.115, -0.235]);
  pen.words(['access', 'content', 'rewrite', 'log'][cylinder], 0, 0.125, 0.024, {
    ink: SECOND, strength: 0.8, align: 'center', turn: cylinder > 1 ? Math.PI : 0,
  });
  pen.bar(-0.05, -0.20, 0.10, 0.0034);
  pen.bar(-0.05, -0.188, 0.07, 0.0034);
}

// The cover: six phases that a handler can stand in, clockwise from the top
// in the order in which nginx runs them. The two petals that are left have
// no words. The lower half is read from the inside.
const PHASES = [
  ['post_read', 'worker process'], ['server_rewrite', 'event loop'], ['rewrite', 'mrb_state'],
  ['access', 'mruby_access_handler'], ['content', 'Nginx::Async'], ['log', 'worker process'],
];
function drawPetal(pen, petal) {
  const upright = petal < 2 || petal > 5, { length } = PETAL, high = -0.074, low = high - 0.022, wide = 0.24;
  const line = [[-wide, high], [-0.062, high], [-0.040, low], [0.040, low], [0.062, high], [wide, high]];
  const within = (limit) => line.map(([x, y]) => [Math.min(limit, Math.max(-limit, x)), y]);
  const middle = (y, cap) => (upright ? y - cap / 2 : y + cap / 2);
  const turned = upright ? {} : UPSIDE_DOWN;
  pen.spray([
    [...within(0.2), [0.19, 0], [-0.19, 0]],
    [...within(0.19), [0.135, -length], [-0.135, -length]],
  ], { blur: 0.05, middle: 0.66, dark: 0.26 });
  pen.grooves(line);
  pen.roundGroove(0, -length - 0.022, 0.078);
  pen.rivets([-0.150, -0.036, 0.0062], [0.150, -0.036, 0.0062], [0.104, -0.172, 0.005], [-0.104, -0.172, 0.005]);
  if (!PHASES[petal]) {
    pen.mark(upright ? 0.090 : -0.090, -0.110, SECOND, !upright);
    return;
  }
  const [phase, note] = PHASES[petal];
  pen.words(phase, 0, middle(-0.0375, 0.0205), 0.0205, { ink: SECOND, align: 'center', track: 0.08, ...turned });
  pen.note(note, 0, middle(-0.122, 0.0095), 0.0095, { align: 'center', track: 0.12, ...turned });
  pen.fill([[-0.128, -0.106], [-0.112, -0.106], [-0.120, -0.120]], FIRST, MARK);
  pen.circle(0.118, -0.113, 0.0068, FIRST, 0.002);
}

// The plate under the cover: a scale, and grooves that run out from the ruby
function drawDial(pen) {
  const at = (angle) => (radius, side) => [
    radius * Math.cos(angle) - side * Math.sin(angle), radius * Math.sin(angle) + side * Math.cos(angle),
  ];
  const rim = polygon(40, DIAL);
  pen.spray([rim], { blur: 0.10, middle: 0.80, dark: 0.30 });
  pen.roundGroove(0, 0, 0.498);
  pen.roundGroove(0, 0, 0.388);
  for (let i = 0; i < 8; i++) {
    const p = at((i + 0.5) * Math.PI / 4);
    for (const side of [-0.030, 0, 0.030]) {
      pen.grooves([p(0.388, side * 0.8), p(0.424, side * 0.8), p(0.446, side * 1.9), p(0.498, side * 1.9)]);
    }
    pen.rivets([...p(0.470, 0.115), 0.006], [...p(0.470, -0.115), 0.006]);
  }
  for (let i = 0; i < 96; i++) {
    const p = at(i * Math.PI / 48), isLong = i % 12 === 0;
    const end = 0.510 + (isLong ? 0.020 : 0.010), half = isLong ? 0.002 : 0.0011;
    pen.fill([p(0.510, -half), p(0.510, half), p(end, half), p(end, -half)], isLong ? SECOND : FIRST, 0.9);
  }
}

// The band of the gold ring, unrolled
function drawBand(pen) {
  const { radius, cap, em, track, drop, top, bottom } = RING.words;
  const height = cap * RUBY_RADIUS, diamond = RING.diamond * RUBY_RADIUS;
  const spacing = { align: 'center', track };
  // The space after the last letter would push the words off their center.
  const half = track * em * RUBY_RADIUS / 2;
  // Three times, so that what crosses the ends of the band is whole
  for (const start of [-BAND_LENGTH, 0, BAND_LENGTH]) {
    pen.engrave(top, start + BAND_LENGTH / 4 + half, -drop[0] * height, height, spacing);
    pen.engrave(bottom, start + BAND_LENGTH * 3 / 4 - half, drop[1] * height, height, { ...spacing, ...UPSIDE_DOWN });
    for (const x of [start, start + BAND_LENGTH / 2]) {
      pen.fill([[x - diamond, 0], [x, -diamond], [x + diamond, 0], [x, diamond]]);
    }
  }
  pen.grooves(...RING.grooves.map((r) => {
    const y = (r - radius) * RUBY_RADIUS;
    return [[-0.1, y], [BAND_LENGTH + 0.1, y]];
  }));
}

/** Both sheets, as canvases: { sheet, air } */
export function drawDecals() {
  const ink = sheetOf(SHEET, amounts(0, 0, 0)), air = sheetOf(AIR_SHEET, brightness(1));
  ink.globalCompositeOperation = 'lighter';
  const draw = (name, count, drawing) => {
    for (let i = 0; i < count; i++) {
      const cell = count > 1 ? name + i : name, { x, y, width, height } = CELLS[cell];
      ink.save();
      ink.beginPath();
      ink.rect(x, y, width, height);
      ink.clip();
      drawing(new Pen(ink, air, cell), i);
      ink.restore();
    }
  };
  draw('face', 5, drawHead);
  draw('front', 1, drawFront);
  draw('cheek', 2, drawCheek);
  draw('rocker', 4, drawRocker);
  draw('petal', 8, drawPetal);
  draw('dial', 1, drawDial);
  draw('band', 1, drawBand);
  return { sheet: ink.canvas, air: air.canvas };
}
