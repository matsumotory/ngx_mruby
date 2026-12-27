// The two timetables of the way around the engine. Its own time runs from 0 to
// 120 (site/art/film/timeline.py). A reader who scrolls goes through it by the
// length of the page. `play` is for the reader who lets the page scroll by
// itself, in seconds. Neither follows from the other.
import { mix, smooth, through } from './curve.js';

export const END = 120;
/** Until this time the ruby answers, after an ask has been handed over. */
export const ANSWER = 122.6;

/** [windows scrolled, time of the film] */
const SCROLL = [
  [0, 0], [0.18, 2.5], [0.62, 9.6], [1.00, 16.4], [1.18, 17.8], [1.62, 25],
  [2.07, 31], [2.42, 34], [2.92, 38.6], [3.47, 45], [3.92, 50.4],
  [4.45, 54], [5.25, 62.0], [5.65, 65.0], [5.85, 66.6], [6.40, 78], [6.66, 82],
  [7.26, 88.4], [7.75, 92.4], [8.35, 97.4], [8.90, 106.2], [9.40, 108.6], [9.65, 110.6], [10.20, 117.4], [10.50, 120],
];
/** [seconds, time of the film] */
const PLAY = [
  [0, 0], [1.4, 0.9], [2.4, 3.0], [5.2, 14.6], [5.9, 16.4], [6.8, 17.8], [8.8, 25],
  [11.6, 31], [14.0, 34], [16.0, 38.6], [19.4, 45], [21.4, 50.4],
  [23.6, 54], [28.8, 62.0], [30.6, 65.0], [31.9, 66.6], [34.3, 78], [35.7, 82],
  [39.9, 88.4], [43.1, 92.4], [47.0, 97.4], [49.8, 106.2], [51.6, 108.6], [52.8, 110.6], [56.0, 117.4], [58.0, 120],
];
export const scroll = through(SCROLL), play = through(PLAY);
export const WINDOWS = scroll.last[0], SECONDS = play.last[0];

/**
 * When the words of each part are there: they come from the first to the second time, and go from the third to the
 * fourth. Those of the tools make room while another plug flies past, and come back.
 */
export const WORDS = {
  see: [-2, -1, 0.3, 2.3],
  route: [25.6, 27.6, 44.0, 45.8],
  budget: [52.0, 53.8, 67.2, 69.2],
  tools: [82.0, 83.8, 88.0, 88.9, 92.4, 93.5, 97.2, 98.9],
  hand: [116.4, 119.0, 999, 1000],
};
/** When what a heading says has happened, and its second line is lit */
export const LIT = { route: [41.6, 42.3], budget: [61.9, 62.5], tools: [94.6, 95.3] };
/** The ask that fits what the reader sees (asks.mjs), or the one that is chosen at the end */
export const askAt = (time) => (time < 24 ? 'docker' : time < 48 ? 'route' : time < 75 ? 'budget' : time < 101 ? 'tools' : time < 112 ? 'docker' : 'chosen');

/** From the last scene to the last ruby */
const TO_RUBY = [97, 105.6];
/** The same for the place of the words: it is there for the title, for the first two scenes, and for the third one. */
const ROOM = [[-2, -1, 2.5, 8], [18, 25.6, 69.2, 75], [75, 82, 200, 201]];
const roomAt = (time) => Math.max(...ROOM.map(([from, on, off, to]) => smooth(from, on, time) * (1 - smooth(off, to, time))));
/** The shape of the pictures of each form, across by down, and where the ruby is in the first one and in the last one */
export const PICTURE = {
  pc: { shape: 2, first: [0.70, 0.46], last: [0.5, 0.45] }, phone: { shape: 0.5, first: [0.62, 0.37], last: [0.5, 0.425] },
};
/** From where to where a picture shows what a scene is about, and the ring around the last ruby in a tall picture: in shares of its height */
const SCENE = { pc: [0, 0.95], phone: [0.123, 0.70] }, RING = 0.5;
/** The lower edge of the bar with the line of Ruby in a tall picture: while the tokens pile up, it goes down with the machine. */
export const barAt = (time) => mix(SCENE.phone[1], 0.765, smooth(52, 60.6, time) * (1 - smooth(62.2, 64.5, time)));
/** A narrow window shows at least this share of the width of a wide picture, and may be so much larger than any picture. */
const LEAST = { pc: 0.6, phone: 0.56 }, LARGER = 1.65;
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
  const mixed = (a, b, k) => [mix(a[0], b[0], k), mix(a[1], b[1], k)], frame = ([high, above]) => ({ high, above });
  if (isWide && words < 0.55 * height) return frame(whole);
  const [from, to] = SCENE[form], least = isWide ? width / shape / LARGER : LEAST.phone * cover;
  const room = words - header, high = (to - from) * most <= room + OVER ? most : Math.min(most, Math.max(least, (room - 2 * AIR) / (to - from)));
  const above = from * high - header - Math.min(AIR, Math.max(0, (words - header - (to - from) * high) / 2));
  const ring = Math.min(cover, Math.max(0.9 * width / shape, (names - header - 2 * AIR) / RING));
  const scene = [high, isWide ? above : Math.max(0, above, barAt(time) * high - words)], ruby = isWide ? whole : [ring, Math.max(0, last[1] * ring - (header + names) / 2)];
  return frame(mixed(mixed(whole, scene, roomAt(time)), ruby, smooth(...TO_RUBY, time)));
}

/**
 * Where a picture is held when the window cuts its sides: at this share of its width, which stays at the same share of
 * the window. It is where the machine is: beside the words, or in the middle.
 */
const across = {
  pc: through([[0, 0.7], [2.5, 0.699], [9.6, 0.58], [14.5, 0.5]]), phone: through([[0, 0.62], [2.5, 0.619], [9.6, 0.5]]),
};
const BESIDE = 0.65; // of a wide picture, while there are words
export const heldAt = (time, form) =>
  mix(across[form].at(time), BESIDE, form === 'pc' ? smooth(18, 25, time) * (1 - smooth(...TO_RUBY, time)) : 0);
