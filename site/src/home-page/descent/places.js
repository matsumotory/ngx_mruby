// The parts of the page that move, and where they are.
import { clamp } from './curves.js';
import { path } from './path.js';

const root = document.documentElement;
const find = (selector) => document.querySelector(selector);
const all = (selector) => [...document.querySelectorAll(selector)];
export const parts = {
  frame: find('.frame'),            // the window that the first two acts share
  engine: find('.engine-layer'),    // the photograph and the drawn engine
  inside: find('.inside-layer'),    // the second act
  waiting: find('.waiting'),        // small blurred pictures of its scenes
  opening: find('.opening'),        // the shade in the ring that the reader goes through
  shades: Object.fromEntries(['title', 'words', 'cover', 'header'].map((name) => [name, find(`.shade-${name}`)])),
  see: find('.see'), title: find('.see-words'), versions: find('.home-versions'), halt: find('.halt'),
  decide: find('.decide'), stack: find('.scene-stack'), scenes: all('.scene'), ruby: all('.ruby'),
  hand: find('.hand'), cover: find('.cover'),
  header: find('header.header'), menu: find('button.site-menu-button'),
};
const isTall = matchMedia('(max-aspect-ratio: 4/5)');

/** Sizes in CSS pixels, and scroll positions */
export const place = {
  width: 0, height: 0,   // of the frame
  isWide: true,
  insideHeight: 0,       // of the second act. On a phone it keeps clear of the bar of the browser.
  windowHeight: 0,
  decide: 0, hand: 0,    // where the second and the third act start
  way: 1,                // the length of the second act
  end: 0,                // the end of the page
  coverScale: 1,         // for one pixel of the picture of the cover
  ruby: [0, 0],          // the point of the frame that the camera goes to, as shares
};

/** `length` is that of the second act in windows. */
export function measure(length) {
  place.width = root.clientWidth;
  place.isWide = !isTall.matches;
  root.style.setProperty('--decide', length.toFixed(3));
  // The words of the scenes are as high as the highest of the three.
  root.style.setProperty('--words', `${parts.stack.offsetHeight}px`);
  place.height = parts.frame.offsetHeight;
  place.insideHeight = place.isWide ? place.height : Math.min(place.height, parts.see.offsetHeight);
  const topOf = (element) => element.getBoundingClientRect().top + scrollY, { width } = place;
  place.decide = topOf(parts.decide);
  place.hand = topOf(parts.hand);
  place.windowHeight = innerHeight;
  place.end = root.scrollHeight - innerHeight;
  place.way = Math.max(1, place.hand - innerHeight - place.decide);
  // A tall picture stays as it is when the cover gets longer (home.css).
  const cover = parts.cover.offsetHeight, unit = Math.max(width / 402, parts.see.offsetHeight / 874);
  place.coverScale = place.isWide ? Math.max(width / 1440, cover / 972) : Math.max(width / 402, Math.min(cover / 946, unit));
  path.fit(place.isWide ? 'wide' : 'low' in root.dataset ? 'low' : 'tall');
  place.ruby = [path.point[0] / width, path.point[1] / place.height];
  shadeTitle();
}

/**
 * Darkens what is behind the title only as far as the two lie over each
 * other: in a tall window the foot of the engine and the title, in a wide one
 * the left side of the engine and the line of versions.
 */
function shadeTitle() {
  const { corner, scale, photograph } = path;
  const covered = place.isWide
    ? (parts.versions.lastElementChild.getBoundingClientRect().right - corner[0] - 816 * scale) / 60
    : (corner[1] + photograph.height * scale * 0.645 - parts.title.offsetTop) / 40;
  parts.title.style.setProperty('--shade', clamp(covered).toFixed(2));
}
