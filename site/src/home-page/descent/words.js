// The words over the pictures on the way down, and the shades behind them.
import { clamp, mix, smooth } from './curves.js';
import { parts, place } from './places.js';

// The petals of the engine open from 0.50 to 0.84 of the way in (index.js).
// The first scene has its words from the moment in which they start.
const FIRST = [0.50, 0.63];
const { shades } = parts;

/** Opaque enough to be read */
const NOW = 0.5;

/**
 * Sets every word for the state of the page (index.js): `into` is the way in,
 * 1 at its end, `p` the time of the second act, and `cover` how far the cover
 * has risen, 0 to 1. A reader who has stopped the motion gets one scene after
 * the other, without anything between them.
 */
export function setWords({ into, p, scene, cover, isStill }, plan) {
  const isInside = into > 0.62;
  const first = isStill ? +isInside : smooth(...FIRST, into);
  // The last words go before the edge of the cover would cut them.
  const stays = 1 - smooth(0, place.isWide ? 0.085 : 0.05, cover);
  const shown = isStill
    ? [0, 1, 2].map((i) => +(i === scene) * first)
    : plan.words(p).map((value, i) => value * stays * (i ? 1 : first));
  parts.scenes.forEach((element, i) => {
    const value = into > 0.4 ? shown[i] : 0;
    // Words come from below and go to above.
    const isComing = i > scene || (!i && into < 1), way = value % 1 ? (isComing ? 1 : -1) * (1 - value) * 10 : 0;
    element.style.opacity = value.toFixed(3);
    element.style.transform = way ? `translateY(${way.toFixed(1)}px)` : '';
    element.classList.toggle('now', value > NOW);
  });
  if (into > 0.4 && cover < 1 && !isStill) {
    parts.ruby.forEach(({ style }, i) => {
      const refused = plan.refused(i, p);
      style.setProperty('--decides', plan.decides(i, p).toFixed(3));
      style.setProperty('--passes', clamp(1 - refused * 2).toFixed(3));
      style.setProperty('--refuses', clamp(refused * 2 - 1).toFixed(3));
    });
  }

  // The words of the first act fade where they stand: moved up, they would lie over the engine.
  const title = isStill ? +(into < 0.4) : 1 - smooth(0.012, 0.12, scrollY / place.windowHeight);
  parts.title.style.opacity = shades.title.style.opacity = title;
  parts.title.classList.toggle('gone', !title);
  // At the top the floor of the studio is seen down to the edge (home.css).
  parts.frame.style.setProperty('--sink', smooth(0, 0.08, into).toFixed(2));
  parts.frame.style.setProperty('--rest', (1 - smooth(0.04, 0.36, into)).toFixed(3));

  const words = isStill ? first : smooth(FIRST[0] - 0.05, FIRST[0] + 0.08, into);
  shades.words.style.opacity = words * (1 - 0.75 * smooth(0.03, 0.2, cover));
  // Behind the rising cover the second act goes dark, so that the two do not compete.
  shades.cover.style.opacity = ((place.isWide ? 0.66 : 0.80) * smooth(0.04, 0.62, cover)).toFixed(3);
  shades.header.style.opacity = smooth(0.03, 0.19, into);
  // The second engine comes out of the dark at the upper left on the way in, behind two links of the header.
  shades.header.style.setProperty('--left', mix(0.6, 1, smooth(0.60, 0.80, into)).toFixed(3));
  parts.header.style.opacity = parts.menu.style.opacity = 1 - smooth(0.75, 0.95, cover);
}

/** Takes back everything that setWords has set, for the page of pictures. */
export function clearWords() {
  const { title, header, menu, halt, frame, scenes, ruby } = parts;
  for (const element of [title, header, menu, halt, frame, ...scenes, ...ruby, ...Object.values(shades)]) {
    element.removeAttribute('style');
    element.classList.remove('gone', 'now', 'front');
  }
}
