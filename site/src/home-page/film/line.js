// Which files of the film come next, and in which of the two sizes. Every run
// of pictures is there twice (reel.js): small, which is in time on a slow
// line, and full. What decides is how fast files have come so far and how fast
// the reader goes, and not the kind of the device.
//
// Times are in ms, and rates in bytes per ms: 1000 of them are 8 Mbit/s.
export const SMALL = 1, FULL = 2;

/**
 * How fast files come, over the time in which one was coming, and how long one
 * waits until it starts to come. These are two things: a fast line to a server
 * that answers after 300 ms brings small files at the pace of a slow line, and
 * large ones not much later. `guess` is the rate for the time before the first
 * file.
 */
export function createLine(guess = 0) {
  let under = 0, since = 0, spent = 0, got = 0, wait = 0;
  return {
    get rate() { return got > 20000 ? got / Math.max(1, spent) : guess; },
    get wait() { return wait; },
    /** A file starts to come, `waited` ms after it was asked for. */
    begin(now, waited = 0) {
      if (!under++) since = now;
      wait = wait ? wait + (waited - wait) * 0.3 : waited;
    },
    end(now, bytes) {
      spent += now - since;
      got += bytes;
      since = now;
      under--;
      if (spent > 3000) [spent, got] = [spent / 2, got / 2]; // What was long ago counts less.
    },
  };
}

const AHEAD = [2, 10]; // runs that are brought before the reader comes to them: before the first move, and at most
/**
 * Up to the first of these rates only small files come. Up to the second one a line is slow: a full file, which holds
 * up the next ones, has to be there long before, and does not follow a small one, because one often pays for what comes.
 */
const SLOW = [260, 500];
export const isSlow = (rate) => rate < SLOW[1];
/** The time that has to be left for a full file, in times of the time that it takes */
const spareAt = (rate) => (isSlow(rate) ? 2.5 : 1.4);
const PATIENCE = 500;  // the time for a full file while the reader rests
const HARDLY = 90;     // A full file that comes so much later than a small one takes its place.
const isResting = (pace) => pace < 1e-5;

/** The runs that the reader may need, the next one first. `pace` is in runs per ms. A slow line uses the time of a rest. */
export function runsAhead({ here, way, pace, count, hasMoved, rate }) {
  const ahead = !hasMoved ? AHEAD[0] : Math.min(AHEAD[1], (isResting(pace) && isSlow(rate) ? 8 : 4) + Math.ceil(pace * 2500));
  const runs = Array.from({ length: ahead + 1 }, (_, n) => here + way * n);
  if (hasMoved) runs.splice(3, 0, here - way);
  return runs.filter((run) => run >= 0 && run < count);
}

/**
 * The file to bring next: { run, size }, or null. `sizeOf(run)` is the size
 * that is there or on its way (0: none), `isComing(run)` whether one is on its
 * way, `bytesOf(run, size)` that of a file, `waiting` counts the bytes that are
 * on their way, and `wait` is the time until an answer starts.
 */
export function nextFile({ here, way, pace, count, hasMoved, rate, wait = 0, waiting = 0, isThrifty = false, sizeOf, isComing, bytesOf }) {
  const runs = runsAhead({ here, way, pace, count, hasMoved, rate });
  const timeFor = (run, size) => (rate ? (waiting + bytesOf(run, size)) / rate : Infinity);
  // The reader goes through a run from the first of these times to the second one.
  const comes = (run) => Math.max(0, Math.abs(run - here) - 0.5) / pace, goes = (run) => (Math.abs(run - here) + 0.5) / pace;
  // Every file waits for its answer, a small one as long as a full one. On a fast line the rest of the time is short for
  // both, also for a reader who is fast. A reader who rests has the time.
  const isHardlyLater = (run) => !isSlow(rate) && (bytesOf(run, FULL) - bytesOf(run, SMALL)) / rate < HARDLY;
  const isInTime = (run) => !isThrifty && rate > SLOW[0] && (isHardlyLater(run) || timeFor(run, FULL) * spareAt(rate) < (isResting(pace) ? PATIENCE : comes(run) - wait));

  // First something for every run. A reader who is faster than the line gets a run further on, instead of one that is
  // over when it comes.
  const missing = runs.filter((run) => !sizeOf(run));
  if (missing.length) {
    const run = isResting(pace) || !rate ? missing[0] : missing.find((run) => wait + timeFor(run, SMALL) < goes(run)) ?? missing.at(-1);
    return { run, size: isInTime(run) ? FULL : SMALL };
  }
  // Then the full size for the small ones that are there
  const better = isSlow(rate) ? undefined : runs.find((run) => !isComing(run) && sizeOf(run) < FULL && isInTime(run));
  return better === undefined ? null : { run: better, size: FULL };
}
