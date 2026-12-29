// How many of the pixels of its screen a device draws while the picture moves: all of them, unless it is late with them.
const LATE = 24;     // ms from one frame to the next
const LOOK = 30;     // frames that are looked at together
const MANY = 1 / 5;  // of them are late: there are too many pixels, when that goes on for
const LONG = 3;      // times, and not in one fast scene only, because
const MOST = 2 / 3;  // of them are late: at once
const CALM = 3;      // times with one late frame at most, or four times as many with more of them: it may get more again
const WAIT = 4000;   // ms until it gets as many as were too many, twice as long after each time
const USELESS = 0.8; // of the time for a frame, with the fewest pixels
export const SHARES = [1, 0.85, 0.7, 0.6, 0.5]; // of the pixels along each side

/**
 * `set` gets the share from now on, which is never less than `least`. Give the result the ms of each frame in which something
 * moves.
 *
 * A device that goes on being late gets fewer pixels, step by step, and more of them again when it has been in time for a
 * while. One that is late in a fast scene only keeps them: the canvas gets another size with each step, for which it is late
 * as well. When the fewest do not help, something else holds it up, such as a phone that saves its battery and gives 30
 * frames a second, and all pixels come back for good.
 */
export function createEase(set, least = 0) {
  const shares = SHARES.filter((share) => share >= least), waits = shares.map(() => WAIT), until = shares.map(() => 0);
  let step = 0, frames = 0, all = 0, late = 0, calm = 0, bad = 0, clock = 0, full = 0, isUseless = false; // `full` is the time for a frame with all pixels.
  const go = (to) => {
    step = to;
    frames = -3; // The canvas gets another size first, which takes some time as well.
    all = late = calm = bad = 0;
    set(shares[step]);
  };
  return (ms) => {
    clock += ms;
    if (isUseless || ++frames <= 0) return;
    all += ms;
    if (ms > LATE) late++;
    if (frames < LOOK) return;
    const mean = all / LOOK, share = late / LOOK;
    frames = all = late = 0;
    if (!step) full = mean;
    if (share >= MANY) {
      calm = 0;
      if (share < MOST && ++bad < LONG) return;
      if (step === shares.length - 1) {
        isUseless = mean > USELESS * full;
        if (isUseless) go(0);
        return;
      }
      until[step] = clock + waits[step];
      waits[step] *= 2;
      go(step + 1);
      return;
    }
    bad = 0;
    if (step && (calm += share > 1 / LOOK ? 1 / 4 : 1) >= CALM && clock >= until[step - 1]) go(step - 1);
  };
}
