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
 */
const PLAY = [
  [0, 0], [1.5, 0.6], [2.3, 3.0], [4.9, 8.0], [6.1, 11.6], [6.9, 14.6], [7.6, 16.4], [8.3, 18.2], [9.5, 25],
  [10.9, 30.9], [11.4, 31.6], [12.9, 32.3], [13.5, 33.4], [14.5, 34], [15.7, 34.5], [16.7, 37], [17.3, 38.6],
  [20.3, 43.9], [21.3, 48], [22.3, 51.2], [23.5, 54],
  [26.9, 62.0], [28.2, 65.0], [28.9, 65.36], [29.6, 65.4], [30.0, 65.5], [32.0, 66.05], [32.6, 66.8], [32.9, 68.6], [33.7, 76], [34.8, 81.5],
  [36.8, 86.0], [37.5, 86.25], [38.1, 86.28], [38.4, 86.36], [40.7, 87.9], [41.5, 89.6],
  [42.9, 92.4], [44.2, 94.8], [44.9, 95.6], [46.8, 96.8], [47.8, 98.8], [49.4, 105.6], [51.0, 108.4], [51.8, 109.6], [54.6, 111.1], [56.8, 117.4], [58.5, 120],
];

const CHANGE = 7;             // px in a frame of 1/60 s, more or less after a second, in a window that is HEIGHT px high
const HEIGHT = 810, POINTS = 300, STEP = 0.02, END = 120, FORMS = ['pc', 'phone'];
const REST = 0.15;            // px in a frame: so slow that nobody sees where it starts
const COVERED = [15.8, 19];   // On the way into the ruby, nothing but light is seen.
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
  const wanted = Array.from(way, (one, i) => one / 60 / Math.max(1e-6, took[i])), speed = [...wanted];
  // Whoever has come so far from rest, with this change of the speed, is as fast as this: v * v = 2 * a * way.
  const from = (i, last) => {
    if (i * STEP > COVERED[0] && i * STEP < COVERED[1]) return;
    speed[i] = Math.min(speed[i], Math.max(REST, Math.sqrt(speed[last] ** 2 + 2 * CHANGE / 60 * way[i])));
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
/** By how much the speed changes at most within a quarter of a second or less: in px in a frame, at which second, in which form */
export function steepest(play) {
  const times = Array.from({ length: Math.floor(play.last[0] * 60) + 1 }, (_, n) => play.at(n / 60)), isCovered = times.map((time) => time > COVERED[0] && time < COVERED[1]);
  let most = [0, 0, ''];
  for (const form of FORMS) {
    const way = movesOf(form), sums = [0];
    way.forEach((one, i) => sums.push(sums[i] + one));
    const wayTo = (time) => { const at = Math.min(way.length, Math.max(0, time / STEP)), i = Math.min(way.length - 1, Math.floor(at)); return sums[i] + way[i] * (at - i); };
    const speeds = times.map((time, n) => (n ? wayTo(time) - wayTo(times[n - 1]) : 0));
    speeds.forEach((speed, n) => {
      for (let i = n; i >= Math.max(0, n - 15) && !isCovered[i]; i--) if (Math.abs(speed - speeds[i]) > most[0]) most = [Math.abs(speed - speeds[i]), n / 60, form];
    });
  }
  return most;
}
export function writePace() {
  const lines = paceOf(), rows = Array.from({ length: Math.ceil(lines.length / 10) }, (_, i) => `  ${lines.slice(i * 10, i * 10 + 10).map((line) => `[${line.join(', ')}]`).join(', ')},\n`);
  fs.writeFileSync(reel('pace.js'), `// Made by the step \`pace\` of art/film/make.mjs. The timetable is in art/film/pace.mjs, which says why the page does not go by it.\n/** [seconds, time of the film] */\nexport const PACE = [\n${rows.join('')}];\n`);
  console.log(`pace.js: ${lines.length} lines, ${lines.at(-1)[0]} seconds`);
}
