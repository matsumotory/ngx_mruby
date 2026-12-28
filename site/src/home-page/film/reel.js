// The pictures of the way around the engine, from their files. A file holds a
// run of pictures, compressed as those of a video, and starts with a whole one.
// A run is taken apart when the reader comes near it, and its pictures stay on
// the graphics processor until the reader is far away again.
//
// Every run is there in two sizes. line.js says which one comes next.
//
// index = { codec, description, width, height, times, runs: [{ first, sizes, url }] }
//   times   the time of the film of each picture, the same in both sizes
//   sizes   the bytes of each picture of a run
import { FULL, createLine, isSlow, nextFile, runsAhead } from './line.js';

export async function canPlay(index) {
  if (!('VideoDecoder' in globalThis)) return false;
  try {
    return (await VideoDecoder.isConfigSupported(configOf(index))).supported;
  } catch {
    return false;
  }
}
const bytes = (text) => Uint8Array.from(atob(text), (letter) => letter.charCodeAt(0));
const configOf = ({ codec, description, width, height }) => ({
  codec, codedWidth: width, codedHeight: height, optimizeForLatency: true, ...(description ? { description: bytes(description) } : {}),
});
const TOGETHER = 3; // files on their way at the same time
const PATIENCE = 6000; // ms in which the server has none of the files: then the page does without the film
const MISHAPS = 2;     // of the browser's decoder in a row

/**
 * `indexes` has that of the small pictures and that of the full ones. `guess` is the rate of the line as far as it is
 * known, and `isThrifty` keeps to the small pictures. Nothing more is asked for while `isShown()` is false. `onPicture` is
 * called when a new picture is there, and `onError` once when the browser cannot go on.
 */
export function createReel(indexes, screen, { guess, isThrifty, isShown, onPicture, onError }) {
  const [{ times, runs }] = indexes, count = times.length, line = createLine(guess), indexOf = (size) => indexes[size - 1];
  const bytesOf = (run, size) => indexOf(size).runs[run].sizes.reduce((a, b) => a + b);
  const files = new Map();    // run => { size, data, coming }: the best data that is there, and the size on its way
  const pictures = new Map(); // picture => { texture, size }
  const free = [], decoders = [];
  const runOf = (i) => {
    let run = runs.length - 1;
    while (runs[run].first > i) run--;
    return run;
  };
  let busy = null, isBroken = false, mishaps = 0; // the run that is being taken apart: { run, size, left }
  let head = 0, way = 1, pace = 0, hasMoved = false, seenAt = 0, seen = 0, target = null; // the run at which the reader will rest

  // ---- The files ----

  let failures = 0, refusedSince = 0;
  const fileOf = (run) => files.get(run) ?? files.set(run, { size: 0, data: null, coming: 0 }).get(run);
  async function bring(run, size) {
    const file = fileOf(run), stopper = new AbortController();
    Object.assign(file, { coming: size, stopper });
    const asked = performance.now();
    let got = 0, isComing = false;
    try {
      const answer = await fetch(indexOf(size).runs[run].url, { signal: stopper.signal, priority: run === runOf(head) ? 'high' : 'low' });
      if (!answer.ok) {
        refusedSince ||= performance.now();
        if (performance.now() - refusedSince > PATIENCE) return fail(new Error(`${answer.status} for a part of the film`));
        throw new Error('not there');
      }
      line.begin(performance.now(), performance.now() - asked);
      isComing = true;
      const data = await answer.arrayBuffer();
      got = data.byteLength;
      failures = refusedSince = 0;
      if (size > file.size) Object.assign(file, { size, data });
    } catch { // Without a connection, the film stays where it is, and goes on when there is one again.
      if (!stopper.signal.aborted) file.waitUntil = performance.now() + Math.min(8000, 1200 * 2 ** failures++);
    }
    if (isComing) line.end(performance.now(), got);
    if (file.stopper === stopper) Object.assign(file, { coming: 0, stopper: null }); // and not a larger one that has been asked for since
    if (isBroken) return;
    if (!got && !stopper.signal.aborted) setTimeout(ask, file.waitUntil - performance.now() + 20);
    ask();
    next();
  }
  /** Brings what the reader needs next. */
  function ask() {
    if (isBroken || !isShown()) return;
    const now = performance.now(), here = runOf(head), state = { here, way, pace, count: runs.length, hasMoved, rate: line.rate, wait: line.wait };
    const wanted = new Set([...(target === null ? [] : [target]), ...runsAhead(state)]);
    let under = 0, waiting = 0;
    for (const [run, file] of files) {
      if (!file.coming) continue;
      if (!wanted.has(run)) file.stopper.abort(); // The reader has gone elsewhere.
      under++;
      waiting += bytesOf(run, file.coming);
    }
    const sizeOf = (run) => {
      const file = files.get(run);
      return !file ? 0 : file.waitUntil > now ? FULL : Math.max(file.size, file.coming);
    };
    // The picture at which the reader will rest comes first, and in full.
    if (target !== null && !isThrifty && !isSlow(line.rate) && sizeOf(target) < FULL) {
      waiting += bytesOf(target, FULL);
      under++;
      bring(target, FULL);
    }
    for (; under < TOGETHER; under++) {
      const file = nextFile({ ...state, waiting, isThrifty, sizeOf, isComing: (run) => Boolean(files.get(run)?.coming), bytesOf });
      if (!file) return;
      waiting += bytesOf(file.run, file.size);
      bring(file.run, file.size);
    }
  }

  // ---- The pictures ----

  function keep() {
    // The run of the playhead and the next one. The last one goes when it is some pictures away.
    const run = runOf(head), { first, sizes } = runs[run], since = way > 0 ? head - first : first + sizes.length - 1 - head;
    const wanted = new Set([run, run + way, target, ...(since < 5 ? [run - way] : [])]);
    for (const [i, { texture }] of pictures) {
      if (wanted.has(runOf(i))) continue;
      pictures.delete(i);
      free.push(texture);
    }
  }
  function made(frame, size) {
    const i = frame.timestamp;
    if (busy?.size === size && runs[busy.run].first <= i && i < runs[busy.run].first + runs[busy.run].sizes.length) {
      const old = pictures.get(i);
      if (!old || old.size < size) {
        const texture = old?.texture ?? free.pop() ?? screen.texture();
        try {
          screen.put(texture, frame);
        } catch (error) { // The browser cannot give a picture to WebGL.
          frame.close();
          fail(error);
          return;
        }
        pictures.set(i, { texture, size });
      }
      busy.left--;
      if (!busy.left) [busy, mishaps] = [null, 0];
    }
    frame.close();
    onPicture(i);
    if (!busy) next();
  }
  function fail(error) {
    if (isBroken) return;
    isBroken = true;
    onError(error);
  }
  /** A browser may take a decoder back that has had nothing to do for a while, or whose page is not seen. The next run gets another one. */
  function lose(size, error) {
    if (error.name !== 'QuotaExceededError' && ++mishaps > MISHAPS) return fail(error);
    decoders[size] = null;
    if (busy?.size === size) busy = null;
    next();
  }
  function decoderOf(size) {
    if (decoders[size]?.state !== 'configured') {
      decoders[size] = new VideoDecoder({ output: (frame) => made(frame, size), error: (error) => lose(size, error) });
      decoders[size].configure(configOf(indexOf(size)));
    }
    return decoders[size];
  }
  const isWhole = (run, size) => {
    const { first, sizes } = runs[run];
    for (let i = first; i < first + sizes.length; i++) if (!(pictures.get(i)?.size >= size)) return false;
    return true;
  };
  /** Takes apart the most important run that is there, but not on the graphics processor. */
  function next() {
    if (isBroken) return;
    const here = runOf(head), run = [here, target, here + way].find((run) => files.get(run)?.size && !isWhole(run, files.get(run).size));
    if (run === undefined || (busy?.run === run && busy.size === files.get(run).size)) return;
    if (busy) {
      if (run !== here || busy.run === here) return; // It first ends what it does, unless the playhead has gone elsewhere.
      decoders[busy.size].close();
      busy = null;
    }
    keep();
    const { size, data } = files.get(run), { first, sizes } = indexOf(size).runs[run], decoder = decoderOf(size);
    busy = { run, size, left: sizes.length };
    let from = 0;
    try {
      sizes.forEach((length, i) => {
        decoder.decode(new EncodedVideoChunk({ type: i ? 'delta' : 'key', timestamp: first + i, duration: 1, data: new Uint8Array(data, from, length) }));
        from += length;
      });
      decoder.flush().catch(() => {});
    } catch (error) { // The decoder is closed, or the file is not what the index says.
      lose(size, error);
    }
  }

  return {
    count,
    /** Where a time of the film is between two pictures: their number, with a fraction */
    placeOf(time) {
      let low = 0, high = count - 1;
      if (time <= times[0]) return 0;
      if (time >= times[high]) return high;
      while (high - low > 1) {
        const middle = (low + high) >> 1;
        if (times[middle] <= time) low = middle;
        else high = middle;
      }
      return low + (time - times[low]) / (times[high] - times[low]);
    },
    timeOf: (i) => times[Math.min(count - 1, Math.max(0, Math.round(i)))],
    /** The playhead is at the picture `place`, and goes on in the direction `direction`. */
    seek(place, direction) {
      const now = performance.now(), from = runOf(head), i = Math.round(place), passed = now - seenAt;
      if (direction) [way, hasMoved] = [direction, true];
      if (passed > 120) { // how fast the reader goes, over a part of a second
        const own = Math.abs(place - seen) / runs[0].sizes.length / passed;
        pace = passed > 1500 ? own : pace + (own - pace) * 0.4;
        [seenAt, seen] = [now, place];
      }
      const isElsewhere = runOf(i) !== from || !files.size;
      head = i;
      if (isElsewhere) ask();
      if (isElsewhere || !isWhole(runOf(i), 1)) next();
    },
    /** The reader will rest at the picture `place`, or goes on (null). */
    aim(place) {
      const run = place === null ? null : runOf(Math.round(place));
      if (run === target) return;
      target = run;
      if (run === null) return;
      ask();
      next();
    },
    /** The reader rests: there is time for larger pictures. */
    rest() {
      pace = 0;
      ask();
    },
    get: (i) => pictures.get(i)?.texture,
    /** The picture that is there and nearest to `i`, in the runs around the playhead */
    nearest(i) {
      let best = null;
      for (const j of pictures.keys()) if (best === null || Math.abs(j - i) < Math.abs(best - i)) best = j;
      return best;
    },
    get isSlow() { return isSlow(line.rate); },
    /** What is there, for the checks: the rate of the line, and the size of the picture at `i` */
    get rate() { return line.rate; },
    sizeAt: (i) => pictures.get(Math.round(i))?.size ?? 0,
    close() {
      isBroken = true;
      for (const { stopper } of files.values()) stopper?.abort();
      for (const decoder of decoders) if (decoder && decoder.state !== 'closed') decoder.close();
      for (const { texture } of pictures.values()) screen.drop(texture);
      for (const texture of free) screen.drop(texture);
      pictures.clear();
    },
  };
}
