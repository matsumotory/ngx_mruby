// How many of the pixels of its screen a device draws while the picture moves: all of them, unless it cannot.
const LATE = 24;     // ms from one frame to the next
const LOOK = 30;     // frames that are looked at together
const MANY = 1 / 2;  // of them are late, and that goes on for
const LONG = 3;      // times: the device cannot draw so many pixels
const TIME = 15;     // ms that a frame may take
const USELESS = 0.8; // of the time that a frame took with more pixels

/**
 * `set` gets the share of the pixels along each side from now on, which is never less than `least`.
 *
 * A device that is late now and then, or in a fast scene, keeps all pixels: the canvas gets another size with each change of
 * their number, and the graphics processor another load. An iPhone that got fewer of them when it was late, and more again
 * when it was in time, was late with 4 to 5 % of its frames, and with 1 % at most in 19 runs in which their number stayed.
 *
 * One that is late all the time gets fewer, at once as many as it can draw. When that does not help, something else holds it
 * up, such as a phone that saves its battery and gives 30 frames a second, and all pixels come back for good.
 */
export function createEase(set, least = 0) {
  let share = 1, frames = 0, all = 0, late = 0, bad = 0, sum = 0, before = Infinity, isDone = false, isAgain = false;
  const go = (to) => {
    share = to;
    frames = -3; // The canvas gets another size first, which takes some time as well.
    all = late = bad = sum = 0;
    set(share);
  };
  return {
    /** A frame in which something moved took so many ms. */
    frame(ms) {
      if (isDone || ++frames <= 0) return;
      all += ms;
      if (ms > LATE) late++;
      if (frames < LOOK) return;
      [bad, sum] = late >= MANY * LOOK ? [bad + 1, sum + all] : [0, 0];
      frames = all = late = 0;
      if (bad < LONG) return;
      const mean = sum / (LONG * LOOK), to = Math.max(least, Math.floor(20 * share * Math.sqrt(TIME / mean)) / 20), isUseless = mean > USELESS * before;
      isDone = isUseless || to >= share;
      before = mean;
      if (isUseless) go(1);
      else if (!isDone) go(to);
    },
    /** The reader rests, and sees all pixels anyway. Once, the device tries to go on with them: it may have been busy with something else. */
    rest() {
      if (isDone || isAgain || share === 1) return;
      isAgain = true;
      before = Infinity;
      go(1);
    },
  };
}
