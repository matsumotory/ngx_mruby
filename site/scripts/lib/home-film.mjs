// The home pages in a browser of the checks: whether they show their film.
//
// The film needs a graphics processor. page.js leaves it out where a processor
// only imitates one, as in most browsers without a window, because it would be
// slow there. GRAPHICS gives Chromium the one of the machine, where there is one. A check that looks at the words and at what one can press shows
// it all the same; what the film itself shows is checked by
// check-home-film.mjs, on a graphics processor.
import sharp from 'sharp';

/** The options with which Chromium without a window uses the graphics processor of this machine */
export const GRAPHICS = process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'];

/** Before the page is opened: it shows its film also on a processor that imitates a graphics processor, with a third of the pixels along each side. */
export const allowFilm = (page) => page.addInitScript(() => {
  window.ngxFilmAnyway = 1 / 3;
  const { getContext } = HTMLCanvasElement.prototype;
  HTMLCanvasElement.prototype.getContext = function (kind, attributes) {
    return getContext.call(this, kind, attributes && { ...attributes, failIfMajorPerformanceCaveat: false });
  };
});
/** Whether the page is the film that follows the scroll position, and not its parts below each other */
export const isFilm = (page) => page.evaluate(() => 'film' in document.documentElement.dataset);
/** Until the lights of the first screen have gone on. A page of parts has none. */
export const lightsAreOn = (page) => page.waitForFunction(() => document.documentElement.dataset.lights === 'done' || !('film' in document.documentElement.dataset), null, { timeout: 15_000 });
/**
 * Gives the page another window, as a phone does that is turned. Safari on a phone moves the page to a scroll position of
 * its own some 300 ms after the page has been told of the window. Here every browser does.
 */
export async function turnTo(page, size) {
  await page.evaluate(() => addEventListener('resize', () => setTimeout(() => scrollTo({ top: scrollY * 0.7 + 90, behavior: 'instant' }), 300), { once: true }));
  await page.setViewportSize(size);
  await page.waitForTimeout(700);
}
/**
 * Whether the letters of these lines of an element are all there. The light that
 * shows them is a mask, which stays when it has passed: without it, nothing may
 * change.
 */
export async function areWhole(page, words, lines = '.phrase') {
  const clip = await page.locator(words).last().evaluate((element) => { const { x, y, width, height } = element.getBoundingClientRect(); return { x, y, width, height }; });
  const read = async () => (await sharp(await page.screenshot({ clip, animations: 'disabled' })).greyscale().raw().toBuffer());
  // Without the pictures behind them, which may still go on
  const alone = await page.addStyleTag({ content: '.screen { visibility: hidden !important }' });
  const own = await read(), unmasked = await page.addStyleTag({ content: `${words} ${lines} { mask: none !important }` }), bare = await read();
  for (const style of [alone, unmasked]) await style.evaluate((element) => element.remove());
  return own.every((light, i) => Math.abs(light - bare[i]) <= 8);
}
