// From which host a file of the way around the engine comes, and when the page leaves the one that is made for them
// (film/host.js; no browser). check-home-film.mjs does it with a real server.
import assert from 'node:assert/strict';

const MEDIA = 'https://media.test', FILE = '/_astro/a.bin', bytes = new Uint8Array(6).fill(7), wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
globalThis.window = { ngxHome: { media: MEDIA } };
/** What the other host does with a request, by the first part of its path. The host of the page has every file. */
const DOES = {
  has: () => new Response(bytes),
  parts: () => new Response(new ReadableStream({ async start(to) { for (const part of [bytes.subarray(0, 2), bytes.subarray(2)]) { await wait(40); to.enqueue(part); } to.close(); } })),
  gone: () => new Response(null, { status: 404 }),
  empty: () => new Response(null, { status: 204 }),
  short: () => new Response(bytes.subarray(1)),
  long: () => new Response(new Uint8Array(9)),
  refuses: () => { throw new TypeError('no connection'); },
  silent: (signal) => new Promise((_, stop) => { signal.addEventListener('abort', () => stop(signal.reason)); }),
  stops: (signal) => new Response(new ReadableStream({ start(to) { to.enqueue(bytes.subarray(0, 3)); signal.addEventListener('abort', () => to.error(signal.reason)); } })),
};
let copies = 0;
/** A page of its own, with the addresses that it asks for */
async function page() {
  const { bringFile } = await import(`../src/home-page/film/host.js?${copies++}`), asked = [];
  const bring = async (does, signal = new AbortController().signal) => {
    globalThis.fetch = async (url, options) => {
      const address = String(url), isMedia = address.startsWith(MEDIA);
      asked.push(isMedia ? 'media' : 'own');
      options.signal.throwIfAborted();
      return isMedia ? DOES[does](options.signal) : new Response(bytes);
    };
    const answer = await bringFile(FILE, { signal }, bytes.length);
    return new Uint8Array(await answer.arrayBuffer());
  };
  return { bring, asked };
}
// One after the other: they share fetch().
for (const [does, hosts] of Object.entries({ has: ['media', 'media'], parts: ['media', 'media'], gone: ['media', 'own', 'own'], empty: ['media', 'own', 'own'], short: ['media', 'own', 'own'], long: ['media', 'own', 'own'], refuses: ['media', 'own', 'own'] })) {
  const { bring, asked } = await page();
  assert.deepEqual(await bring(does), bytes, `a host that ${does}: the file`);
  assert.deepEqual(await bring(does), bytes, `a host that ${does}: the next file`);
  assert.deepEqual(asked, hosts, `a host that ${does}: where the files come from`);
}
for (const does of ['silent', 'stops']) {
  const { bring, asked } = await page(), from = performance.now();
  assert.deepEqual(await bring(does), bytes, `a host that is ${does}: the file`);
  const took = performance.now() - from;
  assert.ok(took > 2300 && took < 3500, `a host that is ${does}: the page waits ${took.toFixed(0)} ms for it`);
  assert.deepEqual(asked, ['media', 'own']);
}
{ // The reader gives up one file after the other, and the time for which the host is silent counts all the same, but not while nothing is asked of it.
  const { bring, asked } = await page(), giveUp = async (ms) => {
    const own = new AbortController(), coming = bring('silent', own.signal);
    setTimeout(() => own.abort(), ms);
    await assert.rejects(coming, { name: 'AbortError' }, 'a file that the reader has given up');
  };
  await giveUp(900);
  await wait(1200);
  await giveUp(900);
  assert.deepEqual(asked, ['media', 'media'], 'the page does not leave a host after 1.8 seconds');
  const from = performance.now();
  assert.deepEqual(await bring('silent'), bytes);
  assert.ok(performance.now() - from < 1200, 'the third file waits for the rest of the 2.5 seconds only');
  await assert.rejects(bring('has', AbortSignal.abort()), { name: 'AbortError' }, 'a file that was given up before');
  assert.deepEqual(asked, ['media', 'media', 'media', 'own'], 'nobody asks for a file that was given up before');
}
console.log('test-home-host: ok; a host that has the files, and 9 ways in which it does not send them');
