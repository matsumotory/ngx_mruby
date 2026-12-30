#!/usr/bin/env node
//
// How the film of the home pages takes its pictures apart for a reader who flicks through it (src/home-page/film/reel.js),
// without a browser: with a clock, a line, a decoder and a graphics processor that are made up, and the files that the
// page really has. One device is as fast as a phone with a screen of 1206 by 2622, which has the twelve pictures of a fine
// file after 20 to 22 ms, and one is half as fast. Both need 10 ms before the first picture of a file.
//
//   node scripts/test-home-reel.mjs
//
// It exits 1 when a frame has no picture at all, when the nearest one that is there is too far away for the way of the
// camera to stand in for the right one (FAR in line.js), when the right pictures come too late where a flick ends, when
// the film does not come to rest with the pictures of its place, or when a picture of the decoder is not given back, also
// when the reader leaves the film.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { WINDOWS, scroll } from '../src/home-page/film/plan.js';

const { createReel } = await import('../src/home-page/film/reel.js');
const { FAR } = await import('../src/home-page/film/line.js');
const FRAME = 1000 / 60, START = 10, MS = {};

// ---- The world around the reel ----
let now = 0, jobs = [], lineFree = 0, open = 0;
const later = (ms, call) => { jobs.push({ at: now + ms, call }); };
/** Lets the time pass, one thing after the other */
async function pass(ms) {
  const end = now + ms;
  for (;;) {
    const next = jobs.filter(({ at }) => at <= end).sort((a, b) => a.at - b.at)[0];
    if (!next) break;
    jobs.splice(jobs.indexOf(next), 1);
    now = Math.max(now, next.at);
    next.call();
    for (let i = 0; i < 10; i++) await Promise.resolve();
  }
  now = end;
}
Object.defineProperty(globalThis, 'performance', { value: { now: () => now }, configurable: true });
Object.assign(globalThis, {
  setTimeout: (call, ms) => later(ms, call),
  /** A line of `rate` bytes per ms that all files share, on which an answer starts after `wait` ms. The address of a file is its length. */
  fetch: (url, { signal }) => new Promise((resolve, reject) => {
    const length = Number(url.split(' ')[1]), stop = () => reject(new DOMException('aborted', 'AbortError'));
    signal.addEventListener('abort', stop);
    later(line.wait, () => resolve({ ok: true, arrayBuffer: () => new Promise((give, fail) => {
      signal.addEventListener('abort', () => fail(new DOMException('aborted', 'AbortError')));
      lineFree = Math.max(now, lineFree) + length / line.rate;
      later(lineFree - now, () => give(new ArrayBuffer(length)));
    }) }));
  }),
  EncodedVideoChunk: class { constructor(about) { Object.assign(this, about); } },
  VideoDecoder: class {
    constructor({ output }) { Object.assign(this, { output, state: 'unconfigured', queue: [], isBusy: false, isIdle: true }); }
    configure({ codedWidth }) { Object.assign(this, { state: 'configured', ms: MS[Object.keys(MS)[widths.indexOf(codedWidth)]] }); }
    decode(chunk) { this.queue.push(chunk); this.work(); }
    flush() { return Promise.resolve(); }
    close() { this.state = 'closed'; this.queue = []; }
    work() {
      if (this.isBusy || !this.queue.length || this.state !== 'configured') return;
      this.isBusy = true;
      const ms = this.ms + (this.isIdle ? START : 0);
      later(ms, () => {
        this.isBusy = false;
        if (this.state !== 'configured') return;
        const { timestamp } = this.queue.shift();
        this.isIdle = !this.queue.length;
        open++;
        let isOpen = true;
        const frame = {
          timestamp,
          close() {
            assert.ok(isOpen, `the picture ${timestamp} is closed twice`);
            assert.ok(!(frame.readAt > now), `the picture ${timestamp} is closed before the graphics processor has read it`);
            isOpen = false;
            open--;
          },
        };
        this.output(frame);
        this.work();
      });
    }
  },
});
const { times, runs, codecs } = JSON.parse(fs.readFileSync(new URL('../src/home-page/film/reel/phone.json', import.meta.url), 'utf8')), kinds = codecs.h265, widths = kinds.map(({ width }) => width);
const indexes = kinds.map((kind) => ({ ...kind, description: undefined, times, runs: runs.map((first, n) => { const sizes = kind.sizes.slice(first, runs[n + 1]); return { first, sizes, url: `${n} ${sizes.reduce((a, b) => a + b)}` }; }) }));
let line = null;
/** The graphics processor reads a picture some frames after the page has asked for it. */
const READ = 40, take = (room, frame) => { frame.readAt = now + READ; return () => now >= frame.readAt; };

// ---- A reader who flicks through the film ----
/** Six flicks, one after the other, over `far` windows each, in `ms`. Gives where the picture on the screen is from in each frame that moves. */
async function flick(rate, wait, far, ms, pause) {
  [now, jobs, lineFree, open, line] = [0, [], 0, 0, { rate, wait }];
  let isShown = true;
  const reel = createReel(indexes, { room: () => ({}), take, chart() {}, drop() {} }, { guess: rate, most: () => kinds.length, isShown: () => isShown, onPicture() {}, onError: (error) => assert.fail(error) });
  let at = 0, before = 0;
  const away = [], landings = [], isThere = () => Boolean(reel.get(Math.floor(before)) && reel.get(Math.min(reel.count - 1, Math.floor(before) + 1)));
  const look = async (windows) => {
    const place = reel.placeOf(scroll.at(Math.min(WINDOWS, windows)));
    reel.seek(place, Math.sign(place - before));
    const near = reel.nearest(place);
    if (place !== before) away.push(near === null ? Infinity : Math.abs(near - place));
    before = place;
    await pass(FRAME);
  };
  for (let t = 0; t < 1500; t += FRAME) await look(0);
  for (let n = 0; n < 6; n++) {
    for (let t = 0; t < ms; t += FRAME) await look(at + far * (1 - (1 - t / ms) ** 3));
    at += far;
    let landed = null;
    for (let t = 0; t < pause; t += FRAME) {
      await look(at);
      if (landed === null && isThere()) landed = t;
    }
    if (pause) landings.push(landed ?? pause);
  }
  // Then the reader rests.
  reel.rest();
  for (let t = 0; t < 1500; t += FRAME) await look(at);
  const i = Math.floor(before), name = `${far} windows in ${ms} ms`;
  assert.ok(isThere(), `${name}: the reader rests at ${reel.timeOf(i)}, and its pictures are not there`);
  assert.equal(open, 0, `${name}: ${open} pictures of the decoder are still open`);
  // The page shows its parts while pictures come: no frame asks for them any more, and all of them are given back.
  const got = { away: [...away], landings }, back = Math.max(0, Math.min(WINDOWS, at) - 3);
  for (let n = 0; n < 200 && !open; n++) await look(back);
  await look(back); // Some of them are on their way to the graphics processor now.
  assert.ok(open, `${name}: no picture has come on the way back`);
  isShown = false;
  reel.leave();
  await pass(500);
  assert.equal(open, 0, `${name}: ${open} pictures of the decoder are still open after the reader has left the film`);
  reel.close();
  return got;
}
const shares = [];
/** The devices, by the ms for a picture of each size: the second one has the twelve of a fine file after 22 ms, as a phone does */
const SLOW = { small: 1, full: 2, fine: 3 }, PHONE = { small: 0.4, full: 0.7, fine: 1 };
for (const [name, device, rate, wait, least, late] of [['50 Mbit/s', SLOW, 6250, 30, 0.93, 50], ['20 Mbit/s', SLOW, 2500, 60, 0.81, 100], ['50 Mbit/s, as fast as a phone', PHONE, 6250, 30, 0.94, 50], ['20 Mbit/s, as fast as a phone', PHONE, 2500, 60, 0.84, 100]]) {
  Object.assign(MS, device);
  const away = [], landings = [];
  for (const [far, ms, pause] of [[0.6, 450, 400], [1, 500, 400], [1.3, 600, 300], [1.7, 700, 0], [0.8, 350, 0], [2.4, 700, 500]]) {
    const seen = await flick(rate, wait, far, ms, pause);
    away.push(...seen.away);
    landings.push(...seen.landings);
  }
  landings.sort((a, b) => a - b);
  const middle = landings[Math.floor(landings.length * 0.9)];
  const without = away.filter((one) => one === Infinity).length, near = away.filter((one) => one <= FAR).length / away.length;
  shares.push(`${name}: the nearest picture is at most ${FAR} away in ${(100 * near).toFixed(1)} % of ${away.length} frames, and where a flick ends, the right ones are there after ${Math.round(middle)} ms in nine of ten`);
  assert.equal(without, 0, `at ${name}, ${without} of ${away.length} frames have no picture at all: the one before them stands still`);
  assert.ok(near >= least, `at ${name}, ${shares.at(-1)}, under ${100 * least} %`);
  assert.ok(middle <= late, `at ${name}, ${shares.at(-1)}, over ${late}`);
}
console.log(`test-home-reel: ok; ${shares.join('; ')}`);
