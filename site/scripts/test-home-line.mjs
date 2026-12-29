// Which files of the film the home page brings, on which line
// (src/home-page/film/line.js): the rate that it measures, the runs that it
// brings before the reader comes to them, and the size of the next one. Then a
// reader goes through the film on lines of different speed, with a clock and a
// line of this program.
//
//   node scripts/test-home-line.mjs [--reel DIR]
//
// DIR has the film, and is src/home-page/film/reel/ without the option.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FINE, FULL, SMALL, createLine, nextFile, runsAhead } from '../src/home-page/film/line.js';
import { END, SECONDS, WINDOWS, play, scroll } from '../src/home-page/film/plan.js';

const [option, folder = fileURLToPath(new URL('../src/home-page/film/reel', import.meta.url))] = process.argv.slice(2);
assert.ok(!option || option === '--reel', 'usage: test-home-line.mjs [--reel DIR]');
const near = (got, want, most, what) => assert.ok(Math.abs(got - want) <= most, `${what}: ${got}, not ${want}`);
/** Bytes per ms of a line, from Mbit/s */
const mbit = (rate) => rate * 125;

// ---- The rate of the line ----
{
  const line = createLine(70);
  assert.deepEqual([line.rate, line.wait], [70, 0], 'before the first file, the rate is the guess');
  line.begin(0);
  line.end(100, 5000);
  assert.equal(line.rate, 70, 'a small file says little about the line');
  line.begin(100);
  line.end(300, 55_000);
  near(line.rate, 200, 1e-9, 'the rate over the time in which files came');
  // Two files that come at the same time share the line, and a pause is not the line's.
  line.begin(5000);
  line.begin(5000);
  line.end(5200, 40_000);
  line.end(5200, 40_000);
  near(line.rate, 140_000 / 500, 1e-9, 'the rate with two files at the same time');
  // What was long ago counts less: after a slow start, the line is known as fast.
  const other = createLine();
  assert.equal(other.rate, 0, 'nothing is known of the line');
  other.begin(0);
  other.end(4000, 200_000);
  for (let at = 4000; at < 14_000; at += 1000) {
    other.begin(at);
    other.end(at + 1000, 1_000_000);
  }
  assert.ok(other.rate > 850, `a line that is fast now is still taken for a slow one (${other.rate.toFixed(0)})`);
  // The time until the server answers is not the line's.
  const far = createLine();
  for (let at = 400; at < 4000; at += 420) {
    far.begin(at, 400);
    far.end(at + 10, 45_000);
  }
  near(far.rate, 4500, 1e-9, 'the rate of a line to a server that answers after 400 ms');
  near(far.wait, 400, 1e-9, 'the time until it answers');
}

// ---- The runs that are brought before the reader comes to them ----
const REST = 0, count = 90, here = 20;
const ahead = (state) => runsAhead({ here, way: 1, pace: REST, count, hasMoved: true, rate: mbit(50), ...state });
assert.deepEqual(ahead({ here: 0, hasMoved: false }), [0, 1, 2], 'before the reader goes down, the first three runs are enough in the size of the window');
assert.deepEqual(ahead({}), [20, 21, 22, 19, 23, 24], 'the next run first, and the one before for the way back');
assert.equal(ahead({ rate: mbit(1.6) }).length, 10, 'a slow line uses the time of a rest for eight runs');
assert.deepEqual(ahead({ way: -1 }), [20, 19, 18, 21, 17, 16], 'on the way up the runs before come first');
assert.deepEqual([ahead({ here: 0, way: -1 }), ahead({ here: count - 1 })], [[0, 1], [89, 88]], 'there is no run before the first one or after the last one');
{
  const fast = ahead({ pace: 1 / 200 }), slow = ahead({ pace: 1 / 4000 });
  assert.ok(fast.length > slow.length && fast.length <= 12, `a fast reader gets ${fast.length} runs, and a slow one ${slow.length}`);
}

// ---- The next file ----
const SIZES = { [SMALL]: 40_000, [FULL]: 150_000, [FINE]: 300_000 }, LETTERS = { [SMALL]: 's', [FULL]: 'f', [FINE]: 'x' }, bytesOf = (run, size) => SIZES[size];
/** Every file that is asked for until there is nothing more to bring, as `20s` for the small file of the run 20, `20f` for the full one and `20x` for the fine one */
function filesFor(state, there = new Map()) {
  const own = new Map(there), asked = [];
  for (let next; asked.length < 100;) {
    next = nextFile({ here, way: 1, pace: REST, count, hasMoved: true, rate: mbit(50), most: FINE, ...state, sizeOf: (run) => own.get(run) ?? 0, isComing: () => false, bytesOf });
    if (!next) return asked;
    assert.ok(next.run >= 0 && next.run < count && next.size > (own.get(next.run) ?? 0), `the run ${next.run} is asked for again`);
    own.set(next.run, next.size);
    asked.push(`${next.run}${LETTERS[next.size]}`);
  }
  assert.fail(`there is no end to the files: ${asked.join(' ')}`);
}
assert.deepEqual(filesFor({ rate: 0, here: 0, hasMoved: false }), ['0s', '1s', '2s'], 'on a line of which nothing is known, the small files come, and two runs ahead of the first one');
assert.deepEqual(filesFor({}), ['20x', '21x', '22x', '19x', '23x', '24x'], 'on a fast line the fine files come at once');
assert.deepEqual(filesFor({ wait: 600 }), ['20x', '21x', '22x', '19x', '23x', '24x'], 'a server that takes its time to answer makes a reader who rests wait for the small files as long as for the fine ones');
assert.deepEqual(filesFor({ most: FULL }), ['20f', '21f', '22f', '19f', '23f', '24f'], 'a window with few pixels gets the full files, and no fine ones');
{
  // A device that needs 400 ms to take a fine run apart gets smaller ones while the reader goes through one in 300, and the fine ones at rest.
  const workOf = (size) => ({ [SMALL]: 10, [FULL]: 60, [FINE]: 400 })[size];
  assert.ok(filesFor({ workOf, pace: 1 / 300, rate: mbit(1000) }).every((file) => !file.endsWith('x')), 'a device that does not keep up gets fine files on the way');
  assert.ok(filesFor({ workOf, pace: 1 / 2000, rate: mbit(1000) }).some((file) => file.endsWith('x')), 'a slow reader gets no fine files');
  assert.ok(filesFor({ workOf }).every((file) => file.endsWith('x')), 'a reader who rests gets no fine files');
  // The full ones do not wait for the device: a reader who goes through a run in 80 ms gets them, and no small ones first.
  assert.ok(filesFor({ workOf, pace: 1 / 80, rate: mbit(1000), most: FULL }).every((file) => file.endsWith('f')), 'a fast reader gets small files on a fast line');
  // Where a finger may start at any moment, only the run at which the reader rests comes fine, if the device or the line
  // needs too long for the next ones.
  const hand = 0.006, quick = (size) => ({ [SMALL]: 10, [FULL]: 30, [FINE]: 60 })[size];
  assert.deepEqual(filesFor({ workOf: quick, hand }), ['20x', '21x', '22x', '19x', '23x', '24x'], 'a quick device on a fast line gets the fine files ahead');
  assert.deepEqual(filesFor({ workOf, hand }), ['20x', '21f', '22f', '19f', '23f', '24f'], 'a slow device gets fine files ahead');
  assert.deepEqual(filesFor({ workOf: quick, hand, rate: mbit(12) }), ['20x', '21f', '22f', '19f', '23f', '24f'], 'on a line of 12 Mbit/s the fine files come ahead');
  assert.ok(filesFor({ workOf, hand, hasMoved: false }).every((file) => !file.endsWith('x')), 'the first screen of a slow device loads fine files');
}
{
  // Before the first move, and after a flick, the small files of the runs further on come, as many as a flick goes through.
  const small = (from, to) => Array.from({ length: to - from + 1 }, (_, n) => `${from + n}s`);
  assert.deepEqual(filesFor({ hasMoved: false }), ['20x', '21x', '22x', ...small(23, 34)], 'the first flick finds no picture on its way');
  assert.deepEqual(filesFor({ hasFlicked: true }), ['20x', '21x', '22x', '19x', ...small(23, 34), '23x', '24x'], 'the next flick finds no picture on its way');
  assert.deepEqual(filesFor({ hasFlicked: true, way: -1 }).slice(4, 16), small(6, 17).reverse(), 'a flick upwards finds no picture on its way');
  // A larger file that comes when the reader is through its run holds up the others.
  assert.ok(filesFor({ hasFlicked: true, pace: 1 / 30, hand: 1 / 30, rate: mbit(20) }, new Map(Array.from({ length: 21 }, (_, n) => [here - 1 + n, SMALL]))).every((file) => parseInt(file) > here + 1), 'files come that are over when they are there');
  assert.deepEqual([filesFor({ hasMoved: false, rate: mbit(1.6) }), filesFor({ hasMoved: false, rate: 0 })], [['20s', '21s', '22s'], ['20s', '21s', '22s']], 'a slow line, or one of which nothing is known, brings more to a reader who stays on the first screen');
}
{
  // On a slow line there is first something for everything around the reader. A full file would take 0.75 seconds.
  const slow = filesFor({ rate: mbit(1.6) });
  assert.deepEqual(slow, ['20s', '21s', '22s', '19s', '23s', '24s', '25s', '26s', '27s', '28s'], 'on a slow line a reader who rests gets eight runs ahead in the small size');
  // Up to 4 Mbit/s nothing comes twice: many pay for what comes over a slow line.
  for (const rate of [mbit(1.6), mbit(3), mbit(3.9)]) for (const pace of [REST, 1 / 6000, 1 / 1500, 1 / 300]) {
    const runs = filesFor({ rate, pace }).map((file) => parseInt(file, 10));
    assert.equal(new Set(runs).size, runs.length, `on a line of ${rate / 125} Mbit/s a larger file follows a small one`);
  }
}
for (const rate of [0, mbit(1.6), mbit(50), mbit(1000)]) for (const pace of [REST, 1 / 3000, 1 / 300]) {
  assert.ok(filesFor({ rate, pace, most: SMALL }).every((file) => file.endsWith('s')), 'a reader whose browser has seen a slow line gets the small files only');
}
{
  // The reader goes through a run in 100 ms, and a small file takes 200: what is over before it comes is left out.
  const { run, size } = nextFile({ here, way: 1, pace: 1 / 100, count, hasMoved: true, rate: mbit(1.6), most: FINE, sizeOf: () => 0, isComing: () => false, bytesOf });
  assert.ok(run >= here + 2 && size === SMALL, `a reader who is faster than the line gets the run ${run}, which is over when it comes`);
  const slower = nextFile({ here, way: 1, pace: 1 / 3000, count, hasMoved: true, rate: mbit(1.6), most: FINE, sizeOf: () => 0, isComing: () => false, bytesOf });
  assert.equal(slower.run, here, 'a reader who is slower than the line gets the run at which the film is');
}
assert.equal(nextFile({ here, way: 1, pace: REST, count, hasMoved: true, rate: mbit(50), most: FINE, sizeOf: () => FINE, isComing: () => false, bytesOf }), null, 'nothing is brought twice');
assert.equal(nextFile({ here, way: 1, pace: REST, count, hasMoved: true, rate: mbit(50), most: FINE, sizeOf: () => SMALL, isComing: () => true, bytesOf }), null, 'a run of which a file is on its way waits for it');

// ---- A reader on a line ----
const [TOGETHER, HAND] = ['TOGETHER', 'HAND'].map((name) => Number(new RegExp(`\\b${name} = ([\\d.]+);`).exec(fs.readFileSync(new URL('../src/home-page/film/reel.js', import.meta.url), 'utf8'))[1]));
/**
 * A reader goes through the film. `timeAt(ms)` is where the film is, `rate` the line in bytes per ms, and `wait` the
 * time until an answer starts. The files on their way share the line. Gives for how much of the time the pictures of the
 * moment were there, small, full or fine, and in the best size that there is, and what has been loaded.
 */
function read({ times, runs, kinds }, { timeAt, length, rate, wait, hand = 0, most = kinds.length }) {
  const sizeIn = (run, size) => kinds[size - 1].sizes.slice(runs[run], runs[run + 1]).reduce((a, b) => a + b), all = runs.map((_, run) => [0, ...kinds.map((_, i) => sizeIn(run, i + 1))]);
  const line = createLine(), there = new Map(), coming = new Map(), STEP = 20, got = { small: 0, full: 0, fine: 0, near: 0, best: 0, bytes: 0 };
  /** The largest size in which a run is there: the finest has some of the runs only. */
  const bestOf = (run) => all[run].findLastIndex((bytes, size) => bytes && size <= most);
  /** The picture of a time, with a fraction */
  const pictureAt = (time) => { const i = Math.max(0, times.findLastIndex((at) => at <= time)); return i + (i + 1 < times.length ? (time - times[i]) / (times[i + 1] - times[i]) : 0); };
  let pace = 0, seen = 0, seenAt = 0;
  for (let now = 0; now < length; now += STEP) {
    const time = timeAt(now), picture = pictureAt(time), own = runs.findLastIndex((first) => first <= Math.round(picture)), place = picture / (runs[1] - runs[0]);
    if (now - seenAt > 120) {
      pace += (Math.abs(place - seen) / (now - seenAt) - pace) * 0.4;
      [seen, seenAt] = [place, now];
    }
    // The files on their way
    const moving = [...coming].filter(([, file]) => now >= file.from + wait);
    for (const [, file] of moving) if (!file.isThere) { file.isThere = true; line.begin(now, wait); }
    for (const [run, file] of moving) {
      file.left -= rate * STEP / moving.length;
      if (file.left > 0) continue;
      coming.delete(run);
      there.set(run, Math.max(there.get(run) ?? 0, file.size));
      line.end(now, all[run][file.size]);
      got.bytes += all[run][file.size];
    }
    // What the page asks for (reel.js)
    const state = { here: own, way: 1, pace, count: runs.length, hasMoved: time > 0, rate: line.rate, wait: line.wait }, wanted = new Set(runsAhead(state));
    for (const [run, file] of coming) if (!wanted.has(run)) { coming.delete(run); if (file.isThere) line.end(now, 0); got.bytes += all[run][file.size] - file.left; }
    while (coming.size < TOGETHER) {
      const next = nextFile({
        ...state, hand, most, waiting: [...coming].reduce((sum, [run, { size }]) => sum + all[run][size], 0),
        sizeOf: (run) => Math.max(there.get(run) ?? 0, coming.get(run)?.size ?? 0), isComing: (run) => coming.has(run), bytesOf: (run, size) => all[run][size],
      });
      if (!next) break;
      coming.set(next.run, { size: next.size, left: all[next.run][next.size], from: now });
    }
    got[['near', 'small', 'full', 'fine'][there.get(own) ?? 0]] += STEP / length;
    if (there.get(own) === bestOf(own)) got.best += STEP / length;
  }
  return got;
}
const MOST = 45e6; // bytes of the film for a reader who sees all of it on a fast line (site/DESIGN.md, "The weight of the home page")
const notes = [];
for (const form of ['pc', 'phone']) {
  const file = path.join(folder, `${form}.json`);
  if (!fs.existsSync(file)) {
    notes.push(`no film for ${form}`);
    continue;
  }
  const { times, runs, codecs } = JSON.parse(fs.readFileSync(file, 'utf8')), last = Math.min(END, times.at(-1));
  const index = { times, runs, kinds: Object.values(codecs)[0] }; // the codec that a browser tries first
  assert.ok(index.kinds.length >= 2, `${form}: the first codec has the small and the full pictures`);
  // The first screen stays for 3 seconds. Then the film runs by itself, or the reader goes through it in half a minute.
  const byItself = { timeAt: (ms) => Math.min(last, play.at(Math.max(0, ms - 3000) / 1000)), length: 3000 + play.inverse(last) * 1000 };
  const byHand = { timeAt: (ms) => Math.min(last, scroll.at(Math.max(0, ms - 3000) / 30_000 * WINDOWS)), length: 3000 + scroll.inverse(last) / WINDOWS * 30_000, hand: HAND };
  const percent = (share) => (100 * share).toFixed(1), MB = (bytes) => (bytes / 1e6).toFixed(1), all = (size) => index.kinds[size - 1].sizes.reduce((a, b) => a + b);
  for (const [who, reader, most] of [['the film by itself', byItself, 0.05], ['a reader in half a minute', byHand, 0.1]]) {
    const slow = read(index, { ...reader, rate: mbit(1.6), wait: 150 }), slower = read(index, { ...reader, rate: mbit(3), wait: 100 });
    // A slow line does not bring a run in all sizes, one after the other.
    for (const own of [slow, slower]) assert.ok(own.bytes <= all(SMALL) + all(FULL), `${form}, ${who}: a slow line brings ${MB(own.bytes)} MB, more than the ${MB(all(SMALL) + all(FULL))} of the small and the full film`);
    assert.ok(slow.near <= most, `${form}, ${who} at 1.6 Mbit/s: for ${percent(slow.near)} % of the time the picture of the moment is not there`);
    const fast = read(index, { ...reader, rate: mbit(50), wait: 30 }), fewer = read(index, { ...reader, rate: mbit(50), wait: 30, most: FULL });
    assert.ok(fast.near <= 0.01 && fast.best >= 0.9, `${form}, ${who} at 50 Mbit/s: for ${percent(fast.best)} % of the time the best picture is there, and for ${percent(fast.near)} % none`);
    assert.ok(fast.bytes <= MOST, `${form}, ${who} at 50 Mbit/s: ${MB(fast.bytes)} MB, more than ${MB(MOST)}`);
    assert.ok(fewer.near <= 0.01 && fewer.full >= 0.9 && fewer.fine === 0, `${form}, ${who} at 50 Mbit/s in a window with few pixels: for ${percent(fewer.full)} % of the time a full picture is there, and for ${percent(fewer.near)} % none`);
    // The first readers after a deployment: the files are not near them yet, and each answer takes its time.
    const far = read(index, { ...reader, rate: mbit(50), wait: 400, most: FULL });
    assert.ok(far.near <= 0.05 && far.full >= 0.8, `${form}, ${who} at 50 Mbit/s from a server that answers after 400 ms: for ${percent(far.full)} % of the time a full picture is there, and for ${percent(far.near)} % none`);
    const seenSlow = read(index, { ...reader, rate: mbit(50), wait: 30, most: SMALL });
    assert.ok(seenSlow.full + seenSlow.fine === 0 && seenSlow.bytes < fewer.bytes, `${form}, ${who}: with the small files only ${MB(seenSlow.bytes)} MB come, and with the full ones ${MB(fewer.bytes)}`);
    notes.push(`${form}, ${who}: without its picture ${percent(slow.near)} % at 1.6 Mbit/s and ${percent(fast.near)} % at 50, fine for ${percent(fast.fine)} %, ${MB(slow.bytes)}, ${MB(fast.bytes)}, in full ${MB(fewer.bytes)} and in small ${MB(seenSlow.bytes)} MB`);
  }
}
console.log(`test-home-line: ok; ${SECONDS} seconds by itself; ${notes.join('; ')}`);
