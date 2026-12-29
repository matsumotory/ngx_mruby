// The pace of the film that goes on by itself: the step `pace` of make.mjs
//
// PLAY says when what happens. Read as it is, the picture starts and stops at once wherever the camera does: from rest to
// 9 px in a frame within a quarter of a second, which looks like a jerk. So this goes through the way with the shape of the
// machine, sees how far the points of the picture move, and gives each start and each stop the time that it needs: their
// speed changes by CHANGE, or less. The page reads the table that comes out of it, src/home-page/film/pace.js (plan.js),
// and scripts/test-home-page.mjs fails when that is another one.
import fs from 'node:fs';
import zlib from 'node:zlib';
import { through } from '../../src/home-page/film/curve.js';
import { cameraAt, machineOf, seenBy } from '../../src/home-page/film/machine.js';
import { reel } from '../lib/paths.mjs';

/**
 * [seconds, time of the film]. Here, too: the reader reads the answer and can press the button. A line of Ruby that
 * changes takes five steps, one after the other: the reader reads it as it was (31.6 to 32.3), its letter turns (to
 * 33.4), the new line is there alone (to 34), the heading goes on (ANSWERS), and can be read (to 34.5) before the camera
 * moves away. While one reads the machine, the first line of the heading steps back (READS).
 *
 * Whatever flies does so at its own speed, and is gone before the film goes slower for the words (test-home-page.mjs).
 * What the closed intake throws back, and the last requests, once flew on while it did: that looked like pictures that
 * come late.
 */
const PLAY = [
  [0, 0], [0.3, 0.6], [0.8, 3.0], [2.52, 8.0], [3.32, 11.6], [3.82, 14.6], [4.22, 16.4], [4.62, 18.2], [5.12, 21.4], [5.52, 25],
  [6.22, 30.9], [6.52, 31.6], [7.34, 32.3], [7.84, 33.4], [8.34, 34], [8.94, 34.5], [9.34, 37], [9.39, 38.6],
  [10.49, 43.9], [10.89, 48], [11.39, 51.2], [11.89, 54],
  [13.49, 62.0], [14.49, 65.2], [15.04, 66.25], [15.24, 66.45], [16.32, 66.85], [16.57, 67.6], [16.72, 69.2], [17.12, 76], [17.72, 81.5],
  [18.77, 86.0], [19.12, 86.25], [19.27, 86.28], [19.42, 86.36], [20.47, 87.9], [20.87, 89.6],
  [21.47, 92.4], [22.27, 94.8], [22.67, 95.6], [23.82, 96.8], [24.22, 98.8], [24.87, 105.6], [25.67, 108.4], [26.07, 109.6], [27.82, 111.1], [28.87, 117.4], [29.48, 120],
];

const CHANGE = 6;             // px in a frame of 1/60 s, more or less after a second, in a window that is HEIGHT px high
export const MOST = 6.5;             // px in a frame: the camera goes no faster, but for the way into the ruby
const HEIGHT = 810, POINTS = 300, STEP = 0.02, END = 120, FORMS = ['pc', 'phone'];
const REST = 0.15;            // px in a frame: so slow that nobody sees where it starts
const COVERED = [15.8, 19];   // On the way into the ruby, nothing but light is seen.
const COMES = 17.2, SOONER = 3; // From here on the next place comes out of the light, and gets slower so many times as fast as anywhere else.
const NEAR = 0.05, CLOSE = 1.2, APART = 0.1; // how well the table keeps to the way, in the time of the film and in px, and the seconds between two of its lines
export const QUARTER = 3.5;   // px in a frame: by no more does the speed change within a quarter of a second or less, in the way that comes out

/** How far the points of the picture move within each STEP, in px, in one form of the page */
function movesOf(form) {
  const all = new Float64Array(END / STEP), file = zlib.gunzipSync(fs.readFileSync(reel(`reel/${form}-machine.bin`)));
  const machine = machineOf(file.buffer.slice(file.byteOffset, file.byteOffset + file.length)), count = machine.points.length / 3;
  const points = Array.from({ length: POINTS }, (_, i) => machine.points.subarray(...[0, 3].map((n) => Math.floor(i * count / POINTS) * 3 + n)));
  const at = (time) => { const camera = cameraAt(machine, time); return points.map((point) => seenBy(camera, point)); };
  const isSeen = ([x, y, far]) => far > 0.2 && Math.abs(x) < machine.aspect / 2 && Math.abs(y) < 0.5;
  let before = at(0);
  return all.map((_, i) => {
    const now = at((i + 1) * STEP), ways = now.flatMap((one, n) => (isSeen(one) && before[n][2] > 0.2 ? [Math.hypot(one[0] - before[n][0], one[1] - before[n][1]) * HEIGHT] : [])).sort((a, b) => a - b);
    before = now;
    return ways.length > POINTS / 25 ? ways[Math.floor(ways.length * 0.8)] : 0;
  });
}

/** [seconds, time of the film] at each STEP, with starts and stops that take their time */
function eased(way) {
  const play = through(PLAY), took = Array.from(way, (_, i) => play.inverse((i + 1) * STEP) - play.inverse(i * STEP));
  const wanted = Array.from(way, (one, i) => one / 60 / Math.max(1e-6, took[i])), speed = wanted.map((one, i) => (i * STEP > COVERED[0] && i * STEP < COVERED[1] - 1 ? one : Math.min(one, MOST)));
  // Whoever has come so far from rest, with this change of the speed, is as fast as this: v * v = 2 * a * way.
  const from = (i, last) => {
    const time = i * STEP, isCovered = time > COVERED[0] && time < COVERED[1], change = isCovered ? CHANGE * SOONER : CHANGE;
    if (isCovered && (last < i || time < COMES)) return;
    speed[i] = Math.min(speed[i], Math.max(REST, Math.sqrt(speed[last] ** 2 + 2 * change / 60 * way[i])));
  };
  for (let i = 1; i < way.length; i++) from(i, i - 1);
  for (let i = way.length - 2; i >= 0; i--) from(i, i + 1);
  let seconds = 0;
  return [[0, 0], ...took.map((one, i) => [seconds += one * (wanted[i] > 0.2 ? wanted[i] / speed[i] : 1), (i + 1) * STEP])];
}

/** The fewest lines through which the page finds the same way: those of PLAY, and more where it would leave it */
function linesOf(all, moved) {
  const between = (from, to) => (x) => {
    let [a, b] = [0, all.length - 1];
    while (b - a > 1) { const middle = (a + b) >> 1; if (all[middle][from] <= x) a = middle; else b = middle; }
    return all[a][to] + (all[b][to] - all[a][to]) * (x - all[a][from]) / Math.max(1e-9, all[b][from] - all[a][from]);
  };
  const secondsAt = between(1, 0), timeAt = between(0, 1), round = (x) => Math.round(x * 100) / 100, lines = PLAY.map(([, time]) => [round(secondsAt(time)), time]);
  for (;;) {
    const way = through(lines);
    let most = 1, worst = null;
    for (let s = 0; s < all.at(-1)[0]; s += STEP) {
      const time = timeAt(s), late = Math.abs(way.at(s) - time), off = late * Math.max(1 / NEAR, moved[Math.min(moved.length - 1, Math.floor(time / STEP))] / STEP / CLOSE);
      if (off > most && lines.every(([other]) => Math.abs(other - s) > APART)) [most, worst] = [off, s];
    }
    if (worst === null) return lines;
    lines.push([round(worst), round(timeAt(worst))]);
    lines.sort((a, b) => a[0] - b[0]);
  }
}

/** The table, [seconds, time of the film], by the larger way of the two forms */
export function paceOf() {
  const [one, other] = FORMS.map(movesOf), way = one.map((moved, i) => Math.max(moved, other[i]));
  return linesOf(eased(way), way);
}
/** [seconds, px in a frame] for each frame of the way: how fast the picture moves in one form, where one sees it */
export function speedsOf(play, form) {
  const way = movesOf(form), sums = [0];
  way.forEach((one, i) => sums.push(sums[i] + one));
  const wayTo = (time) => { const at = Math.min(way.length, Math.max(0, time / STEP)), i = Math.min(way.length - 1, Math.floor(at)); return sums[i] + way[i] * (at - i); };
  const times = Array.from({ length: Math.floor(play.last[0] * 60) + 1 }, (_, n) => play.at(n / 60));
  return times.map((time, n) => [n / 60, n ? wayTo(time) - wayTo(times[n - 1]) : 0]);
}
const isCovered = (time) => time > COVERED[0] && time < COVERED[1] - 1;
/** By how much the speed changes at most within a quarter of a second or less: in px in a frame, at which second, in which form */
export function steepest(play) {
  let most = [0, 0, ''];
  for (const form of FORMS) {
    const speeds = speedsOf(play, form);
    speeds.forEach(([second, speed], n) => {
      for (let i = n; i >= Math.max(0, n - 15) && !isCovered(play.at(i / 60)); i--) if (Math.abs(speed - speeds[i][1]) > most[0]) most = [Math.abs(speed - speeds[i][1]), second, form];
    });
  }
  return most;
}
export function writePace() {
  const lines = paceOf(), rows = Array.from({ length: Math.ceil(lines.length / 10) }, (_, i) => `  ${lines.slice(i * 10, i * 10 + 10).map((line) => `[${line.join(', ')}]`).join(', ')},\n`);
  fs.writeFileSync(reel('pace.js'), `// Made by the step \`pace\` of art/film/make.mjs. The timetable is in art/film/pace.mjs, which says why the page does not go by it.\n/** [seconds, time of the film] */\nexport const PACE = [\n${rows.join('')}];\n`);
  console.log(`pace.js: ${lines.length} lines, ${lines.at(-1)[0]} seconds`);
}
