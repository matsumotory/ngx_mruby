// Which files of the film come next, and in which size. Every run of pictures
// is there small, which is in time on a slow line, full, and fine, with the
// pixels of a large screen. What decides is how many pixels the window has, how
// fast files have come so far, how fast the device takes them apart and how
// fast the reader goes, and not the kind of the device or of its line.
//
// Times are in ms, and rates in bytes per ms: 1000 of them are 8 Mbit/s.
export const SMALL = 1, FULL = 2, FINE = 3;
/** Pictures over which one that is there stands in for a late one */
export const FAR = 6;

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
const NET = 14;        // runs, about as many as a flick goes through
const QUICKLY = 250;   // bytes per ms for each of them, so that all are there after less than 0.2 seconds
const isResting = (pace) => pace < 1e-5;

/** The runs that the reader may need, the next one first. `pace` is in runs per ms. A slow line uses the time of a rest. */
export function runsAhead({ here, way, pace, count, hasMoved, rate }) {
  const ahead = !hasMoved ? AHEAD[0] : Math.min(AHEAD[1], (isResting(pace) && isSlow(rate) ? 8 : 4) + Math.ceil(pace * 2500));
  const runs = Array.from({ length: ahead + 1 }, (_, n) => here + way * n);
  if (hasMoved) runs.splice(3, 0, here - way);
  return runs.filter((run) => run >= 0 && run < count);
}

/**
 * The runs of which a reader who has flicked through some of them gets at least the small files, before the next flick:
 * they are there in no time, and wherever the reader comes to, there is a picture.
 */
export function netAhead({ here, way, count, hasMoved, hasFlicked, rate }) {
  if ((hasMoved && !hasFlicked) || isSlow(rate)) return [];
  return Array.from({ length: Math.min(NET, Math.floor(rate / QUICKLY)) }, (_, n) => here + way * (n + 1)).filter((run) => run >= 0 && run < count);
}

/**
 * The file to bring next: { run, size }, or null. `most` is the largest size that this window can show, `sizeOf(run)`
 * the size that is there or on its way (0: none), `isComing(run)` whether one is on its way, `bytesOf(run, size)` the
 * bytes of a file (0: there is none), `workOf(size)` the time in which the device takes a run apart, `waiting` counts the
 * bytes that are on their way, `wait` is the time until an answer starts, and `hand` the pace that a finger may have the
 * next moment (0: the page goes on by itself).
 */
export function nextFile({ here, way, pace, count, hasMoved, hasFlicked = false, rate, wait = 0, waiting = 0, hand = 0, most, sizeOf, isComing, bytesOf, workOf = () => 0 }) {
  const runs = runsAhead({ here, way, pace, count, hasMoved, rate });
  const timeFor = (run, size) => (rate ? (waiting + bytesOf(run, size)) / rate : Infinity);
  // The reader goes through a run from the first of these times to the second one.
  const comes = (run) => Math.max(0, Math.abs(run - here) - 0.5) / pace, goes = (run) => (Math.abs(run - here) + 0.5) / pace;
  // Every file waits for its answer, a small one as long as a large one. On a fast line the rest of the time is short for
  // each of them, also for a reader who is fast. A reader who rests has the time.
  const isHardlyLater = (run, size) => !isSlow(rate) && (bytesOf(run, size) - bytesOf(run, SMALL)) / rate < HARDLY;
  const isInTime = (run, size) => rate > SLOW[0] && (isHardlyLater(run, size) || timeFor(run, size) * spareAt(rate) < (isResting(pace) ? PATIENCE : comes(run) - wait));
  // The finest pictures come where they do not hold a finger up: a run of them has to be loaded and taken apart before the
  // reader is through it. A finger may start at any moment, so the pace that it may have (`hand`) counts, too. Where the
  // reader rests, the run of the moment comes in any case. The full ones do not ask for that: a picture that comes late is
  // better than a small one that a full one follows.
  const isEasy = (size, run) => size < FINE || (hasMoved && run === here && isResting(pace)) || Math.max(workOf(size), bytesOf(run, size) / rate) * 1.5 < 1 / Math.max(pace, hand);
  /** The largest size that is there before the reader, or small */
  const sizeFor = (run) => {
    let size = most;
    while (size > SMALL && !(bytesOf(run, size) && isEasy(size, run) && isInTime(run, size))) size--;
    return size;
  };

  // Who flicks is through all that is there in no time. So behind the next runs come the small files, before larger ones.
  const further = netAhead({ here, way, count, hasMoved, hasFlicked, rate }), isNear = (run) => Math.abs(run - here) < (hasMoved ? 2 : 3);
  const net = runs.every((run) => sizeOf(run) || !isNear(run)) ? further.find((run) => !sizeOf(run)) : undefined;
  if (net !== undefined) return { run: net, size: SMALL };
  // First something for every run. A reader who is faster than the line gets a run further on, instead of one that is
  // over when it comes.
  const missing = runs.filter((run) => !sizeOf(run));
  if (missing.length) {
    const run = isResting(pace) || !rate ? missing[0] : missing.find((run) => wait + timeFor(run, SMALL) < goes(run)) ?? missing.at(-1);
    return { run, size: sizeFor(run) };
  }
  // Then a larger one for those that are there smaller
  const isWorth = (run, size) => size > sizeOf(run) && (isResting(pace) || wait + timeFor(run, size) < goes(run)); // It comes before the reader is through the run.
  const better = isSlow(rate) ? undefined : runs.find((run) => !isComing(run) && isWorth(run, sizeFor(run)));
  return better === undefined ? null : { run: better, size: sizeFor(better) };
}
