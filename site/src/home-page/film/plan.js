// The two timetables of the way around the engine. Its own time runs from 0 to
// 120 (site/art/film/timeline.py). A reader who scrolls goes through it by the
// length of the page. `play` is for the reader who lets the page scroll by
// itself, in seconds. Neither follows from the other.
import { mix, smooth, through } from './curve.js';

export const END = 120;
/** Until this time the ruby answers, after an ask has been handed over. */
export const ANSWER = 122.6;

/**
 * [windows scrolled, time of the film]. Where something has happened, it is slower, so that nobody passes by the answer
 * and the button below it, but it goes on: who scrolls and sees nothing move thinks that the page hangs.
 */
const SCROLL = [
  [0, 0], [0.18, 2.5], [0.34, 4.6], [0.80, 8.4], [1.05, 12], [1.30, 16.4], [1.48, 17.8], [1.92, 25],
  [2.33, 30.9], [2.43, 31.6], [2.62, 32.3], [2.77, 33.4], [2.92, 34], [3.06, 34.5], [3.16, 35.6], [3.42, 38.6],
  [3.96, 43.95], [4.22, 47], [4.57, 51], [5.02, 54], [5.82, 62.0], [6.18, 64.9],
  [6.26, 65.5], [6.60, 66.05], [6.74, 66.8], [6.88, 68.5], [7.28, 78], [7.54, 82],
  [7.92, 86.2], [7.98, 86.42], [8.34, 87.9], [8.46, 88.5], [8.62, 90.5], [8.83, 92.4], [9.08, 94.8], [9.18, 95.3], [9.54, 97.15], [9.74, 99.5],
  [10.18, 106.2], [10.53, 108.6], [10.66, 110.1], [11.02, 111.25], [11.36, 114], [11.70, 117.4], [12.00, 119], [12.20, 120],
];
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
export const scroll = through(SCROLL), play = through(PLAY);
export const WINDOWS = scroll.last[0], SECONDS = play.last[0];

/** When the words of each part are there: they come from the first to the second time, and go from the third to the fourth. */
export const WORDS = {
  see: [-2, -1, 0.3, 2.3],
  enter: [3.2, 4.6, 8.4, 10.2],
  route: [21.4, 23.2, 44.0, 46.0],
  budget: [48.8, 50.6, 66.7, 68.3],
  tools: [77.4, 79.4, 88.2, 89.0],
  key: [92.4, 93.4, 97.2, 98.9],
  name: [108.6, 109.2, 111.3, 112.8],
  hand: [116.4, 119.0, 999, 1000],
};
/** When what a part says happens: its second line comes at that moment, and not before */
export const ANSWERS = { route: [34.0, 34.2], budget: [65.0, 65.35], tools: [86.0, 86.25], key: [94.6, 95.3], name: [109.7, 110.1] };
/** When the reader reads what stands on the machine: from then on, until the second line comes, the first one steps back. Two bright lines at a time draw the eyes to and fro. */
export const READS = { route: [31.0, 31.5] };
/** When the button below it comes. It goes with the words. It is there in the larger picture at which the film rests nearby (site/art/film/times.py), or a reader who rests would lose it. */
export const OFFERS = { route: [38.6, 39.1], budget: [65.39, 65.49], tools: [86.27, 86.35] };
/** Which part a time belongs to: from the middle between the words of the one before and its own */
const FROM = Object.values(WORDS).map(([comes], i, all) => (i ? (all[i - 1][3] + comes) / 2 : -Infinity));
export const partAt = (time) => FROM.findLastIndex((from) => time >= from);
/**
 * The times of the small pictures that stand for a part of the way, all in one file (signs/). A reader who goes faster
 * than the pictures come sees one of the part whose words are there, and never one of another part.
 */
export const SIGNS = [6, 12.6, 21, 28.2, 42.8, 54, 63, 79.8, 86.4, 95.6, 109.3, 120];
/** How they stand in the file: across and down */
export const SHEET = { pc: [2, 6], phone: [6, 2] };
/** The number of the one for a time: the nearest of its part. The first screen has none, because its photograph is there. */
export const signAt = (time) => SIGNS.reduce((best, at, i) => (partAt(at) === partAt(time) && (best < 0 || Math.abs(at - time) < Math.abs(SIGNS[best] - time)) ? i : best), -1);
/** Where a place of picture `i` is in the file, as a matrix by rows */
export function placeOfSign(i, form) {
  const [across, down] = SHEET[form];
  return [1 / across, 0, (i % across) / across, 0, 1 / down, Math.floor(i / across) / down, 0, 0, 1];
}
/** The ask that fits what the reader sees (asks.mjs) */
export const askAt = (time) => (time < 21 ? 'docker' : time < 48 ? 'try-route' : time < 75 ? 'try-budget' : time < 101 ? 'try-tools' : 'docker');

/** From the last scene to the last ruby */
const TO_RUBY = [97, 105.6];
/** The same for the place of the words: it is there for the title, for the first two scenes, and for the third one. */
const ROOM = [[-2, -1, 2.5, 8], [15.6, 23, 67.4, 73], [73, 79.2, 200, 201]];
const roomAt = (time) => Math.max(...ROOM.map(([from, on, off, to]) => smooth(from, on, time) * (1 - smooth(off, to, time))));
/** The shape of the pictures of each form, across by down, and where the ruby is in the first one and in the last one */
export const PICTURE = {
  pc: { shape: 2, first: [0.70, 0.46], last: [0.5, 0.45] }, phone: { shape: 0.5, first: [0.6188, 0.37], last: [0.5, 0.425] },
};
/** From where to where a picture shows what a scene is about, and the ring around the last ruby in a tall picture: in shares of its height */
const SCENE = { pc: [0, 0.95], phone: [0.123, 0.70] }, RING = 0.5;
/** The lower edge of the bar with the line of Ruby in a tall picture: while the tokens pile up, it goes down with the machine. */
export const barAt = (time) => mix(SCENE.phone[1], 0.765, smooth(52, 60.6, time) * (1 - smooth(62.2, 64.5, time)));
/** A narrow window shows at least this share of the width of a wide picture, and may be so much larger than any picture. */
const LEAST = { pc: 0.6, phone: 0.56 }, LARGER = 1.65;
/**
 * While one reads in a scene, the camera of the pictures hardly moves. So the page itself goes on towards them, from the
 * first to the second of these times, and every step of the reader moves something. It comes back from the third to the
 * fourth one, where the camera is fast.
 */
const NEARER = [[38.6, 45.2, 46.6, 50.5], [83.8, 88.8, 89.4, 92.2], [94.2, 97.4, 97.8, 99.4]], MOST = 1.045;
export const nearerAt = (time) => mix(1, MOST, Math.max(...NEARER.map(([from, to, back, gone]) => smooth(from, to, time) * (1 - smooth(back, gone, time)))));
const AIR = 8; // px between a scene and the words or the header, where there is room
const OVER = 4; // px by which a scene may reach over the letters of its heading when the picture then covers the stage
/**
 * How high the pictures are in a stage at a moment, and how much of them is above it, in px. They cover the stage, or
 * end inside it, in the dark (screen.js). Where the words are beside the machine, that is all. In other windows a scene
 * stands between the header and its heading, and then the last ruby takes the place that it needs: in a tall picture,
 * that between the header and the names below it. `header` is the lower edge of the header, `words` the upper one of
 * the heading, and `names` that of the names.
 */
export function frameOf(form, { width, height, header, words, names }, time = 0) {
  const { shape, last } = PICTURE[form], cover = Math.max(height, width / shape), isWide = form === 'pc';
  const most = isWide ? Math.min(cover, width / shape / LEAST.pc) : cover, whole = [most, (most - height) * 0.49];
  const mixed = (a, b, k) => [mix(a[0], b[0], k), mix(a[1], b[1], k)], nearer = nearerAt(time);
  const frame = ([high, above], middle) => ({ high: high * nearer, above: (middle + above) * nearer - middle });
  if (isWide && words < 0.55 * height) return frame(whole, height / 2);
  const [from, to] = SCENE[form], least = isWide ? width / shape / LARGER : LEAST.phone * cover;
  const room = words - header, high = (to - from) * most * MOST <= room + OVER ? most : Math.min(most, Math.max(least, (room - 2 * AIR) / (to - from) / MOST));
  // When the page has come nearer, that much more of the scene is above and below.
  const above = from * high - header - Math.min((AIR + (MOST - 1) * room / 2) / MOST, Math.max(0, (room - (to - from) * high) / 2));
  const ring = Math.min(cover, Math.max(0.9 * width / shape, (names - header - 2 * AIR) / RING));
  const scene = [high, isWide ? above : Math.max(0, above, barAt(time) * high - words)], ruby = isWide ? whole : [ring, Math.max(0, last[1] * ring - (header + names) / 2)];
  return frame(mixed(mixed(whole, scene, roomAt(time)), ruby, smooth(...TO_RUBY, time)), (header + words) / 2);
}

/**
 * Where a picture is held when the window cuts its sides: at this share of its width, which stays at the same share of
 * the window. It is where the machine is: beside the words, or in the middle.
 */
const across = {
  pc: through([[0, 0.7], [2.5, 0.699], [9.6, 0.58], [14.5, 0.5]]), phone: through([[0, 0.6188], [2.5, 0.6178], [9.6, 0.5]]),
};
const BESIDE = 0.65; // of a wide picture, while there are words
export const heldAt = (time, form) =>
  mix(across[form].at(time), BESIDE, form === 'pc' ? smooth(18, 25, time) * (1 - smooth(...TO_RUBY, time)) : 0);
