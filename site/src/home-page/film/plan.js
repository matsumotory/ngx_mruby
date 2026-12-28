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
/** [seconds, time of the film]. Where something has happened, it nearly rests: the reader reads the answer and can press the button below it. */
const PLAY = [
  [0, 0], [1.8, 0.6], [2.6, 3.0], [5.2, 8.0], [6.4, 11.6], [7.2, 14.6], [7.9, 16.4], [8.6, 18.2], [9.8, 25], [11.4, 31],
  [12.6, 33.4], [13.7, 36.4], [14.8, 40.6], [15.6, 42.6], [19.4, 43.9], [20.4, 48], [21.4, 51.2], [22.6, 54],
  [26.0, 62.0], [27.3, 65.0], [28.1, 66.0], [32.4, 67.4], [33.6, 76], [34.8, 82], [36.4, 86.1], [37.2, 86.6], [41.2, 87.15], [42.2, 88.2],
  [43.6, 92.0], [44.9, 94.8], [45.6, 95.6], [47.6, 96.4], [48.8, 98.6], [50.4, 105.6], [52.0, 108.4], [52.8, 109.6], [56.6, 111.1], [58.8, 117.4], [60.5, 120],
];
export const scroll = through(SCROLL), play = through(PLAY);
export const WINDOWS = scroll.last[0], SECONDS = play.last[0];

/** When the words of each part are there: they come from the first to the second time, and go from the third to the fourth. */
export const WORDS = {
  see: [-2, -1, 0.3, 2.3],
  enter: [3.2, 4.6, 8.4, 10.2],
  route: [21.4, 23.2, 44.0, 46.0],
  budget: [48.8, 50.6, 67.4, 70],
  tools: [77.4, 79.4, 88.0, 88.9],
  key: [92.4, 93.4, 97.2, 98.9],
  name: [109.0, 109.5, 111.3, 112.8],
  hand: [116.4, 119.0, 999, 1000],
};
/** When what a part says happens: its second line comes at that moment, and not before */
export const ANSWERS = { route: [33.0, 33.9], budget: [64.6, 65.3], tools: [86.05, 86.4], key: [94.6, 95.3], name: [109.7, 110.1] };
/** When the button below it comes. It goes with the words. */
export const OFFERS = { route: [42.4, 42.8], budget: [66.0, 66.3], tools: [86.62, 86.72] };
/** The ask that fits what the reader sees (asks.mjs) */
export const askAt = (time) => (time < 21 ? 'docker' : time < 48 ? 'try-route' : time < 75 ? 'try-budget' : time < 101 ? 'try-tools' : 'docker');

/** From the last scene to the last ruby */
const TO_RUBY = [97, 105.6];
/** The same for the place of the words: it is there for the title, for the first two scenes, and for the third one. */
const ROOM = [[-2, -1, 2.5, 8], [15.6, 23, 67.4, 73], [73, 79.2, 200, 201]];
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
