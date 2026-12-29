// How many of the pixels of its screen a device draws: all of them, unless it is late with them.
const LATE = 24;   // ms from one frame to the next
const COUNT = 60;  // frames that are looked at together
const MANY = 1 / 3, FEW = 1 / 20; // of them are late
const CALM = 5;    // times in a row with few of them
const FASTER = 0.8; // of the time for a frame, with fewer pixels
export const SHARES = [1, 0.7, 0.5]; // of the pixels along each side

/**
 * `set` gets the share from now on. Give the result the ms of each frame in which something moves.
 *
 * A device that is late draws fewer pixels, to see whether that helps. When it does not, something else holds it up,
 * such as a phone that saves its battery and gives 30 frames a second, and these pixels come back for good. When it does,
 * the device may only have been busy for a moment. So after some time it gets more of them again, once for each step.
 */
export function createEase(set) {
  const again = new Set(); // the steps to which it has come back
  let step = 0, last = SHARES.length - 1, frames = 0, all = 0, late = 0, calm = 0, before = 0; // `last` is the last step that is of any use.
  const go = (to) => {
    step = to;
    calm = 0;
    set(SHARES[step]);
  };
  return (ms) => {
    all += ms;
    if (ms > LATE) late++;
    if (++frames < COUNT) return;
    const mean = all / COUNT, share = late / COUNT, was = before;
    frames = all = late = before = 0;
    if (was && mean > FASTER * was) { // It draws fewer, and that does not help.
      last = step - 1;
      go(last);
    } else if (share >= MANY && step < last) {
      before = mean;
      go(step + 1);
    } else if (step && !again.has(step - 1) && share <= FEW && ++calm >= CALM) {
      again.add(step - 1);
      go(step - 1);
    }
  };
}
