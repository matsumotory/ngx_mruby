// The words inside the engine, drawn on one sheet: the names on signs, on the
// list of tools and at the requests, the words on the panels, the statuses on
// the flaps, the dial of the gauge, and the engraving of the gold ring.
import { BAND_LENGTH, FONT, RING } from '../engine/decals.js';
import { PRINT } from '../engine/paint.js';
import { SCALE } from './places.js';

export const SHEET = { width: 2048, height: 1024 };

/** The font size of the names on the sheet, in pixels */
export const EM = 104;
/**
 * The names, and how wide they are in em, measured in the face that draws
 * them. The keys and the budget are those of examples/agent-proxy, the tools
 * those of test/conf/conf.d/122-mcp-tool-profiles.conf.
 */
export const NAMES = {
  agent: 2.03, 'model-a': 2.93, 'model-b': 2.93, 'model-c': 2.92, MCP: 1.46, trial: 1.45, write_note: 3.82,
  search_documents: 6.77, documents: 3.95, get_document: 5.09, list_versions: 4.53,
};
const PHASES = ['access', 'log'], STATUSES = ['403', '429'];

/** Where each drawing is on the sheet: [x, y, width, height] in pixels from the upper left */
export const CELLS = {
  band: [0, 0, 2048, 74],
  access: [0, 530, 290, 132], log: [302, 530, 144, 132],
  403: [0, 700, 560, 308], 429: [572, 700, 560, 308],
  // The gauge of the tall picture is smaller, and so are the words on it larger.
  dialWide: [1536, 512, 512, 512], dialTall: [1144, 640, 384, 384],
};
{ // The names stand in rows, each with room for its haze.
  let x = 0, y = 90;
  for (const [name, ems] of Object.entries(NAMES)) {
    const width = Math.ceil(ems * EM) + 44;
    if (x + width > SHEET.width) {
      x = 0;
      y += 140;
    }
    CELLS[name] = [x, y, width, 132];
    x += width + 12;
  }
}

/** A cell from its lower left to its upper right corner, 0 to 1, without its outermost pixels: [u0, v0, u1, v1] */
export const cornersOf = (name) => {
  const [x, y, width, height] = CELLS[name];
  return [
    (x + 1) / SHEET.width, (y + height - 1) / SHEET.height, (x + width - 1) / SHEET.width, (y + 1) / SHEET.height,
  ];
};

// ---- The pen ----

const DEGREES = Math.PI / 180;
// The names are amounts and not colors: 255 where the letter is, 0 in the dark
// line around it. The shader gives them their color.
const LETTER = 'rgb(255, 255, 255)', EDGE = 'rgb(0, 0, 0)';
const font = (size) => `600 ${size}px ${FONT}`;

function drawNames(pen) {
  pen.lineWidth = 13;
  pen.font = font(EM);
  for (const name in NAMES) {
    const [x, y, width, height] = CELLS[name];
    const at = [name, x + width / 2, y + height / 2 + EM * 0.25]; // small letters and capitals around one middle
    pen.fillStyle = LETTER;
    pen.strokeStyle = EDGE;
    pen.strokeText(...at);
    pen.fillText(...at);
  }
  pen.fillStyle = PRINT.phase;
  for (const phase of PHASES) {
    const [x, y, width] = CELLS[phase];
    pen.fillText(phase, x + width / 2, y + 92);
  }
}

function drawStatuses(pen) {
  pen.strokeStyle = pen.fillStyle = PRINT.status;
  pen.lineWidth = 7;
  pen.font = font(238);
  pen.letterSpacing = '8px';
  for (const status of STATUSES) {
    const [x, y, width, height] = CELLS[status];
    pen.beginPath();
    pen.roundRect(x + 21, y + 21, width - 42, height - 42, 20);
    pen.stroke();
    pen.fillText(status, x + width / 2 + 4, y + height / 2 + 88);
  }
  pen.letterSpacing = '0px';
}

/**
 * The dial. `size` are the font sizes of the limit, the key and the unit;
 * `limitAt` is how far the number of the limit is from the middle, and
 * `keyAt` and `unitAt` how far the two words are below it.
 */
function drawDial(pen, cell, { size, limitAt, keyAt, unitAt }) {
  const [left, top, width] = CELLS[cell], middle = 256, { zero, sweep, limit } = SCALE;
  const angle = (share) => -(zero - sweep * share) * DEGREES;
  const mark = (share, from, to, thick, color) => {
    const x = Math.cos(angle(share)), y = Math.sin(angle(share));
    pen.strokeStyle = color;
    pen.lineWidth = thick;
    pen.beginPath();
    pen.moveTo(middle + from * x, middle + from * y);
    pen.lineTo(middle + to * x, middle + to * y);
    pen.stroke();
  };
  const word = (text, ems, below, color) => {
    pen.font = font(ems);
    pen.fillStyle = color;
    pen.fillText(text, middle, middle + below);
  };
  pen.save();
  pen.translate(left, top);
  pen.scale(width / 512, width / 512);
  for (let i = 0; i <= 50; i++) {
    const share = i / 50, isLong = i % 5 === 0;
    const color = share > limit + 0.001 ? PRINT.overLimit : PRINT.dial;
    mark(share, isLong ? 196 : 214, 236, isLong ? 6 : 3, color);
  }
  pen.strokeStyle = PRINT.overLimit;
  pen.lineWidth = 9;
  pen.beginPath();
  pen.arc(middle, middle, 244, angle(limit), angle(1));
  pen.stroke();
  mark(limit, 172, 250, 9, PRINT.limit);
  const beside = angle(limit) + 0.40; // of its mark
  pen.font = font(size[0]);
  pen.fillStyle = PRINT.dial;
  pen.textBaseline = 'middle';
  pen.fillText('200', middle + limitAt * Math.cos(beside), middle + limitAt * Math.sin(beside));
  pen.textBaseline = 'alphabetic';
  word('trial', size[1], keyAt, PRINT.dial);
  word('tokens', size[2], unitAt, PRINT.dialFaint);
  pen.restore();
}

// The band of the gold ring, unrolled as in engine/decals.js, drawBand, but in one color
function drawBand(pen) {
  const [, top, width, height] = CELLS.band, { radius, cap, em, track, drop, ...words } = RING.words;
  const scale = width / (BAND_LENGTH / 0.212);              // the pixels of one radius of the ruby
  const y = top + height / 2, corner = RING.diamond * scale;
  const half = track * em * scale / 2;                      // the space after the last letter
  const engrave = (text, x, base) => {
    pen.fillText(text, x, base);
    pen.strokeText(text, x, base);
  };
  pen.fillStyle = pen.strokeStyle = PRINT.engraved;
  pen.font = font(em * scale);
  pen.letterSpacing = `${track * em * scale}px`;
  for (const groove of RING.grooves) {
    for (const [thick, strength] of [[10.8, 0.34], [6.4, 0.65]]) {
      pen.globalAlpha = strength;
      pen.lineWidth = thick;
      pen.beginPath();
      pen.moveTo(0, y - (groove - radius) * scale);
      pen.lineTo(width, y - (groove - radius) * scale);
      pen.stroke();
    }
  }
  pen.globalAlpha = 1;
  pen.lineWidth = 3;
  engrave(words.top, width / 4 + half, y + drop[0] * cap * scale);
  pen.save();
  pen.translate(width * 3 / 4 - half, y - drop[1] * cap * scale);
  pen.rotate(Math.PI);
  engrave(words.bottom, 0, 0);
  pen.restore();
  for (const x of [0, width / 2, width]) {
    pen.beginPath();
    for (const [dx, dy] of [[-corner, 0], [0, -corner], [corner, 0], [0, corner]]) pen.lineTo(x + dx, y + dy);
    pen.fill();
  }
  pen.letterSpacing = '0px';
}

/** The sheet, as a canvas. The page has to load the face before. */
export function drawSheet() {
  const canvas = document.createElement('canvas'), pen = canvas.getContext('2d');
  canvas.width = SHEET.width;
  canvas.height = SHEET.height;
  pen.lineJoin = 'round';
  pen.textAlign = 'center';
  drawNames(pen);
  drawStatuses(pen);
  drawDial(pen, 'dialWide', { size: [42, 74, 42], limitAt: 150, keyAt: 112, unitAt: 160 });
  drawDial(pen, 'dialTall', { size: [62, 96, 60], limitAt: 138, keyAt: 120, unitAt: 178 });
  drawBand(pen);
  return canvas;
}
