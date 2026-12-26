// How finely the second act is drawn. When its frames come late, it is drawn
// with fewer pixels, and with all of them again while the reader rests: two
// steps lead back. When that fails twice, it stays as it is.
const LATE = 26, REST = 900, STEP_DOWN = 0.82, LEAST = 0.45; // milliseconds, milliseconds, factors
let late = 0, good = 0, raisedAt = -Infinity, failures = 0, easing = 0;

export const pace = {
  quality: 1,          // the share of the pixels in each direction
  hasChanged: false,   // the canvases need another size
  movedAt: 0,          // when the page scrolled last
  /** After a frame that was drawn at the time `now`; `ask` asks for another one. */
  watch(now, ask) {
    requestAnimationFrame((next) => {
      const passed = next - now;
      if (passed > LATE && passed < 250) {
        late++;
        good = 0;
      } else {
        late = Math.max(0, late - 0.34);
        good++;
      }
      if (late <= 9 || pace.quality <= 0.46) return;
      if (now - raisedAt < 6000) failures++;
      late = good = 0;
      change(Math.max(LEAST, pace.quality * STEP_DOWN), ask);
    });
    if (pace.quality === 1 || failures > 1) return;
    clearTimeout(easing);
    easing = setTimeout(() => {
      if (good <= 60 || performance.now() - pace.movedAt <= REST) return;
      raisedAt = performance.now();
      good = 0;
      change(Math.min(1, pace.quality * 1.5), ask);
    }, 1000);
  },
};
function change(quality, ask) {
  pace.quality = quality;
  pace.hasChanged = true;
  ask();
}
