// The pictures of the way around the engine, from their files. A file holds a
// run of pictures, compressed as those of a video, and starts with a whole one.
// A run is taken apart when the reader comes near it, and its pictures stay on
// the graphics processor until the reader is far away again.
//
// Every run is there in up to three sizes. line.js says which one comes next.
//
// index = { codec, description, width, height, times, runs: [{ first, sizes, url }] }
//   times   the time of the film of each picture, the same in all sizes
//   sizes   the bytes of each picture of a run
import { FAR, FINE, FULL, SMALL, createLine, isSlow, netAhead, nextFile, runsAhead } from './line.js';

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
const JUMP = 1 / 12;   // runs per ms, nine windows in a second: whoever is faster has gone to another place, and stays there
const FLICK = 1 / 60;  // runs per ms: only a flick is so fast, for some time
const LEAD = 30;       // ms from a picture that is asked of the decoder to the frame that shows it

const HAND = 0.006;    // runs per ms, two thirds of a window in a second: what a finger may do next
const ALL_TOGETHER = 8; // files that come at the same time while the first screen waits for all of them
const PATIENT = 8000;  // ms that it waits for the largest ones
const LENT = [6, 90];  // frames of the screen, and ms, for which a picture stays open after the graphics processor has got it
const ROOMS = 18;      // pictures that are on the graphics processor at the same time: those of three runs
const LONGEST = 12000; // ms that it waits at all
const sleep = (ms) => new Promise((after) => { setTimeout(after, ms); });

/**
 * `indexes` has that of the small pictures and those of the larger ones. `guess` is the rate of the line as far as it is
 * known, and `most()` the largest size that the window can show. Nothing more is asked for while `isShown()` is false.
 * `onPicture` is called when a new picture is there, and `onError` once when the browser cannot go on.
 */
export function createReel(indexes, screen, { load = (...all) => fetch(...all), guess, most, isShown, onPicture, onError }) {
  const [{ times, runs }] = indexes, count = times.length, line = createLine(guess), indexOf = (size) => indexes[size - 1];
  const bytesOf = (run, size) => indexOf(size).runs[run].sizes.reduce((a, b) => a + b);
  const files = new Map();    // run => { size, data, coming }: the best data that is there, and the size on its way
  const pictures = new Map(); // picture => { room, size }
  const arrived = [];         // pictures that are taken apart and not yet on the graphics processor: { i, size, frame }
  let begun = null;           // the picture that has its colors there, and not yet its map: { i, size, room }
  const lent = [];            // those that the graphics processor may still have to read: { frame, since, at }
  const free = [], decoders = [], work = []; // rooms for pictures, and for each size its decoder and the ms that it needs for a run
  const runOf = (i) => {
    let run = runs.length - 1;
    while (runs[run].first > i) run--;
    return run;
  };
  let busy = null, isBroken = false, mishaps = 0; // the run that is being taken apart: { run, size, count, made, first }
  let head = 0, way = 1, pace = 0, hasMoved = false, hasFlicked = false, seenAt = 0, seen = 0, target = null, isJump = false; // the run at which the reader will rest, and whether it is so far away that nobody looks at what lies between
  let hand = HAND, rush = 0, quick = 0, lookedAt = 0, lookedFrom = 0; // `rush` is the pace of this moment: a flick is over before `pace` knows of it. `quick` is for how long.
  const middle = () => (isJump ? target : runOf(head)); // the run that matters most

  // ---- The files ----

  let failures = 0, refusedSince = 0, taken = 0; // the bytes of the files that have come
  const came = { files: 0, bytes: 0, from: 0, to: 0 }; // and how many since the first screen waits, from when to when
  const fileOf = (run) => files.get(run) ?? files.set(run, { size: 0, data: null, coming: 0 }).get(run);
  async function bring(run, size) {
    const file = fileOf(run), stopper = new AbortController();
    Object.assign(file, { coming: size, stopper });
    const asked = performance.now();
    let got = 0, isComing = false;
    try {
      const answer = await load(indexOf(size).runs[run].url, { signal: stopper.signal, priority: run === middle() ? 'high' : 'low' }, bytesOf(run, size));
      if (!answer.ok) {
        refusedSince ||= performance.now();
        if (performance.now() - refusedSince > PATIENCE) return fail(new Error(`${answer.status} for a part of the film`));
        throw new Error('not there');
      }
      line.begin(performance.now(), performance.now() - asked);
      isComing = true;
      const data = await answer.arrayBuffer();
      got = data.byteLength;
      taken += got;
      const when = answer.url && performance.getEntriesByName(answer.url).findLast(({ startTime }) => startTime > asked - 5); // A page that is busy hears of a file much later than it came.
      Object.assign(came, { files: came.files + 1, bytes: came.bytes + got, from: Math.min(came.from, when?.startTime || asked), to: Math.max(came.to, when?.responseEnd || performance.now()) });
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
  let isBringingAll = false, isFurnishing = false, furnished;
  const isFurnished = new Promise((after) => { furnished = after; }); // All is ready on the graphics processor.
  /**
   * Whatever the way needs there once only is done while the first screen waits: the memory for all pictures that are there
   * at the same time, and the programs. A phone takes many ms for each, which a frame of the way does not have. It is done
   * with the first picture, for one room in each frame of the screen, and nobody sees it.
   */
  async function furnish(frame, i, first) {
    isFurnishing = true;
    screen.warm(first);
    while (isBringingAll && !isBroken && pictures.size + free.length < ROOMS) {
      await new Promise((after) => { requestAnimationFrame(after); });
      if (!isBringingAll || isBroken) break; // The window has got other pictures meanwhile, or the page shows its parts.
      const room = screen.room();
      screen.take(room, frame);
      screen.chart(room, times[i]);
      free.push(room);
    }
    lend(frame);
    giveRestBack();
    furnished();
  }
  /**
   * Brings all of them before the way opens, several at a time: in this size as far as they come in time on this line, and
   * otherwise in a smaller one. `onShare` gets the share of what is done, which is less than 1 until all is ready. After
   * `longest` ms the way opens all the same, and what is missing comes on it, as the larger ones of a slow line do.
   */
  async function bringAll(largest, onShare = () => {}, { patient = PATIENT, longest = LONGEST } = {}) {
    const from = performance.now(), guess = line.rate, left = runs.map((_, run) => run), own = (run, size) => { while (size > SMALL && !bytesOf(run, size)) size--; return size; };
    let there = 0;
    const sizeInTime = () => {
      // The files come side by side. When the first one is there, nearly all of the others are as well, and from then on those
      // on their way are half there. Without them, a fast line looks many times slower than it is, and gets smaller pictures.
      const passed = performance.now() - from, { files: n, bytes } = came, rate = n ? bytes / n * Math.max(ALL_TOGETHER, n + ALL_TOGETHER / 2) / Math.max(1, came.to - came.from) : guess;
      let size = passed > patient ? SMALL : Math.min(largest, indexes.length);
      while (size > SMALL && rate && left.reduce((sum, run) => sum + bytesOf(run, own(run, size)), 0) / rate > patient - passed) size--;
      return size;
    };
    const bringSome = async () => {
      while (left.length && isBringingAll && !isBroken) {
        const wanted = sizeInTime(), run = left.shift(), file = fileOf(run), size = own(run, wanted);
        while (file.size < size && isBringingAll && !isBroken) {
          if (file.coming || file.waitUntil > performance.now()) await sleep(30);
          else await bring(run, size);
        }
        onShare(++there / (runs.length + 1));
      }
    };
    Object.assign(came, { files: 0, bytes: 0, from, to: 0 });
    isBringingAll = true;
    if (pictures.size) furnished(); // The way is open already.
    await Promise.race([Promise.all([isFurnished, ...Array.from({ length: ALL_TOGETHER }, bringSome)]), sleep(longest)]);
    isBringingAll = false;
    ask();
  }
  /** Brings what the reader needs next. */
  function ask() {
    if (isBroken || isBringingAll || !isShown()) return;
    const now = performance.now(), here = middle(), state = { here, way, pace: isJump ? 0 : pace, count: runs.length, hasMoved, hasFlicked, hand: Math.max(hand, rush), rate: line.rate, wait: line.wait };
    const wanted = new Set([...(target === null ? [] : [target]), ...runsAhead(state), ...netAhead(state)]);
    let under = 0, waiting = 0;
    for (const [run, file] of files) {
      if (!file.coming) continue;
      if (!wanted.has(run)) file.stopper.abort(); // The reader has gone elsewhere.
      under++;
      waiting += bytesOf(run, file.coming);
    }
    const sizeOf = (run) => {
      const file = files.get(run);
      return !file ? 0 : file.waitUntil > now ? FINE : Math.max(file.size, file.coming);
    };
    const largest = Math.min(indexes.length, most());
    // The picture at which the reader will rest comes first, and as large as the window can show it.
    const workOf = (size) => work[size] ?? (size === FINE ? 3 * (work[FULL] ?? 0) : 0); // before the first fine run, by its pixels
    let best = largest;
    if (best === FINE && target !== null && !(Math.max(workOf(FINE), bytesOf(target, FINE) / line.rate) * 1.5 < 1 / Math.max(pace, hand, rush))) best = FULL; // as in line.js
    while (target !== null && best > SMALL && !bytesOf(target, best)) best--;
    if (target !== null && best > SMALL && !isSlow(line.rate) && sizeOf(target) < best) {
      waiting += bytesOf(target, best);
      under++;
      bring(target, best);
    }
    for (; under < TOGETHER; under++) {
      const file = nextFile({ ...state, waiting, most: largest, sizeOf, bytesOf, isComing: (run) => Boolean(files.get(run)?.coming), workOf });
      if (!file) return;
      waiting += bytesOf(file.run, file.size);
      bring(file.run, file.size);
    }
  }

  // ---- The pictures ----

  /** The picture that is there and nearest to `i`, or null */
  function nearestTo(i) {
    let best = null;
    for (const j of pictures.keys()) if (best === null || Math.abs(j - i) < Math.abs(best - i)) best = j;
    return best;
  }
  function keep() {
    // The run of the playhead and the next one. The last one goes when it is some pictures away.
    const run = runOf(head), { first, sizes } = runs[run], since = way > 0 ? head - first : first + sizes.length - 1 - head;
    const wanted = new Set([run, run + way, run + lead(), target, ...(since < 5 ? [run - way] : [])]);
    // While none of them is there, the nearest of the others stays: it stands in for them (player.js).
    const stays = [...pictures.keys()].some((i) => wanted.has(runOf(i))) ? null : nearestTo(head);
    for (const [i, { room }] of pictures) {
      if (wanted.has(runOf(i)) || i === stays || room === begun?.room) continue;
      pictures.delete(i);
      free.push(room);
    }
    drop(({ i }) => !wanted.has(runOf(i)));
  }
  /** Gives pictures back that nobody is going to see. */
  function drop(isGone) {
    for (let n = arrived.length - 1; n >= 0; n--) if (isGone(arrived[n])) arrived.splice(n, 1)[0].frame.close();
  }
  function made(frame, size) {
    const i = frame.timestamp;
    if (busy?.size !== size || runOf(i) !== busy.run) return frame.close(); // of a run that nobody waits for any more
    if (isBroken || !isShown()) frame.close(); // The page has gone to its parts, and the decoder ends what it has begun.
    else arrived.push({ i, size, frame });
    // How long a run takes, from the pictures after its first one, which is a whole one and has waited for the decoder. The
    // last ones may wait for those before them to be shown.
    if (!busy.made) busy.first = performance.now();
    if (++busy.made === 4) {
      const took = (performance.now() - busy.first) * busy.count / 3;
      work[size] = work[size] ? work[size] + (took - work[size]) * 0.3 : took;
    }
    if (busy.made === busy.count) [busy, mishaps] = [null, 0];
    onPicture(i);
    if (!busy) next();
  }
  /** The second half of the work for a picture */
  function finish() {
    const { i, size, room } = begun;
    begun = null;
    screen.chart(room, times[i]);
    pictures.set(i, { room, size });
  }
  /**
   * Puts the pictures on the graphics processor, first the one that is seen first. A run comes at once from the decoder, and
   * three pictures in one frame of the screen make it long. So the work for one goes over two frames, its colors and
   * then its map, and where others wait the next one begins when one is finished. Only the two of the moment do not wait,
   * nor do any while a finger flicks through the way, which goes on without them otherwise, or when more than a dozen are
   * there: a decoder may stop until its pictures are closed. Where the page goes on by itself, none of them makes a frame
   * longer than by one picture: nobody sees that a picture comes a frame later, and everybody that the page stands still.
   */
  function put(place) {
    const waits = ({ i }) => (i - place) * way < -1 ? 100 + Math.abs(i - place) : Math.abs(i - place), hasFinished = Boolean(begun), isFlick = hand > 0 && rush > HAND && Boolean(busy);
    if (begun) finish();
    const most = hand > 0 || isBringingAll ? 3 : 1;
    for (let n = 0; arrived.length && n < most;) {
      const first = arrived.reduce((best, one) => (waits(one) < waits(best) ? one : best)), isUrgent = isBringingAll || isFlick || arrived.length > 12 || waits(first) < 1;
      if (!isUrgent && (n || (hasFinished && arrived.length < 2))) return;
      arrived.splice(arrived.indexOf(first), 1);
      const { i, size, frame } = first, old = pictures.get(i);
      if (old?.size >= size) {
        frame.close();
        continue;
      }
      const room = old?.room ?? free.pop() ?? screen.room();
      if (begun) finish();
      try {
        screen.take(room, frame);
      } catch (error) { // The browser cannot give a picture to WebGL.
        frame.close();
        return fail(error);
      }
      lend(frame);
      begun = { i, size, room };
      n++;
      if (isUrgent && !(hasFinished && most === 1)) finish();
      if (isBringingAll && !isFurnishing) furnish(frame.clone(), i, room);
    }
  }
  /**
   * The graphics processor reads a picture later than the page asks for it, and the decoder puts the next one in the place of
   * one that is closed: on a busy phone, a picture then had what a later one shows. So each stays open for as long as the
   * graphics processor can be behind. To ask it whether it has read one, Safari waits until it has done all that it was told
   * before, up to 9 ms on an iPhone.
   */
  let frames = 0;
  function lend(frame) { lent.push({ frame, since: frames, at: performance.now() }); }
  function giveBack() {
    const now = performance.now(), [most, ms] = LENT;
    frames++;
    while (lent.length && frames - lent[0].since > most && now - lent[0].at > ms) lent.shift().frame.close();
  }
  /** No frame of the screen gives them back any more: the page shows its parts, or another form of the pictures. */
  function giveRestBack() {
    giveBack();
    if (lent.length) setTimeout(giveRestBack, 50);
  }
  function fail(error) {
    if (isBroken) return;
    isBroken = true;
    furnished(); // Nobody waits for it any more.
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
  const isThere = (i, size) => pictures.get(i)?.size >= size || (begun?.i === i && begun.size >= size) || arrived.some((one) => one.i === i && one.size >= size);
  const isWhole = (run, size) => {
    const { first, sizes } = runs[run];
    for (let i = first; i < first + sizes.length; i++) if (!isThere(i, size)) return false;
    return true;
  };
  // Who is through a run before the device has taken it apart gets its first picture only, which is a whole one, and the way
  // of the camera from there on (player.js). Otherwise each run would be given up before it is seen.
  const isTooFast = (size) => work[size] * 1.2 > 1 / rush;
  /** The runs by which a reader who flicks is further on when the next picture is on the screen */
  const lead = () => (isJump ? 0 : way * Math.round(rush * LEAD));
  /** Takes apart the most important run that is there, but not on the graphics processor. */
  function next() {
    if (isBroken || !isShown()) return;
    const isDone = (run, { size }) => (isTooFast(size) ? isThere(runs[run].first, size) : isWhole(run, size));
    // Beside larger pictures, a small one is seen as a blur. While a larger file of its run is on its way, and a larger
    // picture is near enough to go on as the camera does (player.js), the small ones wait.
    const isNear = [...pictures].some(([i, { size }]) => size > SMALL && Math.abs(i - head) <= FAR), waits = ({ size, coming }) => size === SMALL && coming > SMALL && isNear;
    const here = Math.min(runs.length - 1, Math.max(0, middle() + lead())), run = [here, target, here + way].find((run) => files.get(run)?.size && !waits(files.get(run)) && !isDone(run, files.get(run)));
    if (run === undefined || (busy?.run === run && busy.size === files.get(run).size)) return;
    if (busy) {
      // It first ends what it does, unless that is behind the reader, or further on than what will be seen.
      if (run !== here || busy.count === 1 || ((busy.run - middle()) * way >= 0 && (here - busy.run) * way >= 0)) return;
      decoders[busy.size].close();
      const { run: old } = busy;
      busy = null;
      drop(({ i }) => runOf(i) === old);
    }
    keep();
    const { size, data } = files.get(run), { first, sizes } = indexOf(size).runs[run], decoder = decoderOf(size);
    const wanted = isTooFast(size) ? sizes.slice(0, 1) : sizes;
    busy = { run, size, count: wanted.length, made: 0, first: 0 };
    let from = 0;
    try {
      wanted.forEach((length, i) => {
        decoder.decode(new EncodedVideoChunk({ type: i ? 'delta' : 'key', timestamp: first + i, duration: 1, data: new Uint8Array(data, from, length) }));
        from += length;
      });
      decoder.flush().catch(() => {});
    } catch (error) { // The decoder is closed, or the file is not what the index says.
      lose(size, error);
    }
  }

  return {
    count, work,
    get taken() { return taken; },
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
    /** The playhead is at the picture `place`, and goes on in the direction `direction`, or `isByItself` at a pace that one knows. */
    seek(place, direction, isByItself = false) {
      hand = isByItself ? 0 : HAND;
      const now = performance.now(), from = runOf(head), i = Math.round(place), passed = now - seenAt;
      if (direction) [way, hasMoved] = [direction, true];
      if (passed > 120) { // how fast the reader goes, over a part of a second
        const own = Math.abs(place - seen) / runs[0].sizes.length / passed;
        pace = own > JUMP ? 0 : passed > 1500 ? own : pace + (own - pace) * 0.4;
        [seenAt, seen] = [now, place];
      }
      const since = now - lookedAt;
      if (since > 0) { // It rises over some frames, and falls at once: where the reader lands, all pictures come.
        const speed = Math.abs(place - lookedFrom) / runs[0].sizes.length / since;
        rush = Math.min(speed, rush) + Math.max(0, speed - rush) * Math.min(1, since / 50);
        quick = speed < JUMP && rush > FLICK ? quick + since : 0; // The film follows a jump for a shorter time.
        hasFlicked ||= !isByItself && quick > 200;
      }
      [lookedAt, lookedFrom] = [now, place];
      const isElsewhere = runOf(i) !== from || !files.size;
      head = i;
      if (isElsewhere) ask();
      if (isElsewhere || !isWhole(runOf(i), SMALL)) next();
      giveBack();
      put(place);
    },
    /** The reader will rest at the picture `place`, or goes on (null). With `isFar`, the film is about to leap over a scene to it. */
    aim(place, isFar = false) {
      const run = place === null ? null : runOf(Math.round(place)), leaps = isFar && run !== null;
      if (run === target && leaps === isJump) return;
      [target, isJump] = [run, leaps];
      if (run === null) return;
      ask();
      next();
    },
    /** The reader rests: there is time for larger pictures. */
    rest() {
      pace = rush = 0;
      ask();
      next();
    },
    get: (i) => pictures.get(i)?.room,
    nearest: nearestTo,
    get isSlow() { return isSlow(line.rate); },
    bringAll,
    /** The page shows its parts: what waits for the next frames of the screen is not seen any more. */
    leave() {
      isBringingAll = false;
      furnished();
      for (const { stopper } of files.values()) stopper?.abort();
      drop(() => true);
      giveRestBack();
    },
    /** Pictures wait for the next frames of the screen. */
    get isPutting() { return arrived.length + lent.length > 0 || Boolean(begun); },
    /** What is there, for the checks: the rate of the line, the time for a run of each size, and the size of the picture at `i` */
    get rate() { return line.rate; },
    work,
    sizeAt: (i) => pictures.get(Math.round(i))?.size ?? 0,
    close() {
      furnished();
      isBroken = true;
      drop(() => true);
      giveRestBack();
      for (const { stopper } of files.values()) stopper?.abort();
      for (const decoder of decoders) if (decoder && decoder.state !== 'closed') decoder.close();
      for (const { room } of pictures.values()) screen.drop(room);
      for (const room of free) screen.drop(room);
      if (begun) screen.drop(begun.room);
      begun = null;
      pictures.clear();
    },
  };
}
