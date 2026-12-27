// A page of Chromium in which the modules of the home page (site/src/home-page/) can be imported, such as
// /engine/decals.js. It has the face of the words on the machine, and draws with the graphics processor.
import { chromium } from 'playwright';
import { serve } from '../../scripts/lib/serve.mjs';
import { HOME_PAGE } from './paths.mjs';

/** Runs use(page), and closes the page after it. */
export async function withPage(use) {
  const server = await serve(HOME_PAGE), browser = await chromium.launch({
    channel: 'chromium', // the whole browser: its headless shell may draw without the graphics processor
    args: process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'],
  });
  try {
    const page = await browser.newPage();
    await page.route(`${server.url}/`, (route) => route.fulfill({ contentType: 'text/html', body: '' }));
    await page.goto(server.url);
    await page.evaluate(() => Promise.all(['500', '600'].map(async (weight) => {
      const face = new FontFace('Barlow Condensed', `url(/fonts/barlow-condensed-${weight}.woff2)`, { weight });
      document.fonts.add(await face.load());
    })));
    return await use(page);
  } finally {
    await browser.close();
    await server.close();
  }
}

/** The bytes of a picture that a page gives as a data URL */
export const bytesOf = (dataUrl) => Buffer.from(dataUrl.slice(dataUrl.indexOf(',') + 1), 'base64');
