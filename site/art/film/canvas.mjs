// The canvas of the page (src/home-page/film/screen.js) in a browser of its own, for the programs here that draw with it.
import fs from 'node:fs';
import http from 'node:http';
import zlib from 'node:zlib';
import { chromium } from 'playwright';

const FILM = new URL('../../src/home-page/film/', import.meta.url);
export const SIZE = { pc: [960, 480], phone: [480, 960] }; // in which they draw

/**
 * Gives `work` a page with an empty canvas. The page has the modules of the film, the file of the machine at /machine and
 * the pictures that `pictureOf` gives for a time at /picture/TIME. `change` may change the text of screen.js.
 */
export async function withCanvas({ machine, pictureOf, change = (source) => source }, work) {
  const server = http.createServer((request, response) => {
    const { pathname } = new URL(request.url, 'http://host'), [, folder, time] = pathname.split('/');
    if (pathname === '/machine') return response.end(zlib.gunzipSync(fs.readFileSync(machine)));
    if (folder === 'picture') return fs.createReadStream(pictureOf(Number(time))).pipe(response);
    if (!/^\/[\w-]+\.js$/.test(pathname)) return response.writeHead(200, { 'content-type': 'text/html' }).end('<!DOCTYPE html><canvas></canvas>');
    const source = fs.readFileSync(new URL(pathname.slice(1), FILM), 'utf8');
    return response.writeHead(200, { 'content-type': 'text/javascript' }).end(pathname === '/screen.js' ? change(source) : source);
  });
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const browser = await chromium.launch({ args: process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'] });
  try {
    const page = await browser.newPage({ viewport: { width: 1000, height: 1000 } });
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    return await work(page);
  } finally {
    await browser.close();
    server.close();
  }
}
