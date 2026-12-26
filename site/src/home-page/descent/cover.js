// The cover of the engine, which rises over the second act. Its picture has
// four layers: the cover in weak light, the wide light on its right side, the
// narrow one along its left edge, and the red light. While it rises, the wide
// light goes over into the narrow one.
import { clamp, mix, smooth } from './curves.js';
import { parts, place } from './places.js';

const { cover: element } = parts;
let set = '', isAsked = false;

/** `ruby` is that of the second act at its end, and the red light leaves the ring below it. */
export function lightCover(risen, isStill, ruby) {
  const past = clamp((scrollY - place.hand) / place.windowHeight);
  const wide = isStill ? 1 : mix(1, 0.6, smooth(0.35, 1, risen)) + 0.2 * past;
  const narrow = isStill ? 1 : mix(0.08, 1, smooth(0.30, 0.95, risen)) - 0.25 * past;
  // Its red light goes on above the edge of the cover, to meet that of the
  // second act. When the edge comes to where the light leaves the ring, it ends there.
  const edge = place.hand - scrollY + element.offsetTop + (place.isWide ? 46 : 41) * place.coverScale;
  const above = clamp((edge - ruby.y - 1.55 * ruby.radius) / (44 * place.coverScale));
  const values = [narrow, wide, above].map((value) => value.toFixed(2)), next = values.join();
  if (next === set) return;
  set = next;
  ['--narrow', '--wide', '--above'].forEach((name, i) => element.style.setProperty(name, values[i]));
}

/** Loads the picture before the reader comes to it. Until it is there, a dark red surface rises. */
export function loadCover() {
  if (isAsked) return;
  isAsked = true;
  const images = [...element.querySelectorAll('.layer img')];
  element.classList.add('loads');
  for (const image of images) image.loading = 'eager';
  Promise.all(images.map((image) => image.decode().catch(() => {}))).then(() => element.classList.remove('loads'));
}

export function clearCover() {
  set = '';
  element.removeAttribute('style');
}
