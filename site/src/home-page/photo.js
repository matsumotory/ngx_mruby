// The photograph of the first act: the end of its lights, and another paint.
// Where it lies on the way into the engine is a matter of descent/path.js.
const root = document.documentElement, { dataset } = root, home = window.ngxHome;
export const box = document.querySelector('.photo');

const wait = (time) => new Promise((resolve) => setTimeout(resolve, time));
/** Two frames: what has changed is on the screen. */
const isSeen = () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
// The red light has reached the floor after 2.9 seconds. Then the ruby only calms down.
const LIGHTS = 2900;

export const photo = {
  scheme: dataset.scheme,
  /** The lights have begun to go on. */
  get isLit() { return dataset.lights === 'on' || dataset.lights === 'done'; },
  /** There is nothing left to see of them but the ruby that calms down. */
  get isDone() {
    if (!('moving' in dataset) || dataset.lights === 'done') return true;
    return dataset.lights === 'on' && performance.now() - home.litAt > LIGHTS;
  },
  /** The lit photograph is there, and not only the dark or the small blurred one. */
  get isThere() { return box.dataset.came === 'lit'; },
  /** Shows the end of the lights at once. */
  finish() {
    dataset.lights = 'done';
    home.light?.();
  },
  /** The reader goes on: lets the lights go on `rate` times as fast. */
  hurry(rate) {
    if (photo.isDone || photo.isFast || !photo.isLit) return;
    photo.isFast = true;
    const now = performance.now(), left = Math.max(0, LIGHTS - now + home.litAt);
    home.litAt = now - LIGHTS + left / rate;
    for (const animation of box.getAnimations({ subtree: true })) animation.updatePlaybackRate(rate);
  },
  /**
   * Resolves when the light has passed over the whole paint. The band of light
   * moves on its own, but the mask of the photograph has to be painted: work
   * on the main thread at that time would let the band run ahead of it. If the
   * photograph has not come yet, waits for 1.5 seconds, or until isUrgent().
   */
  async isShown(isUrgent) {
    const start = performance.now();
    const isPassing = () => dataset.lights === 'on' && box.getAnimations({ subtree: true })
      .some(({ animationName, playState }) => animationName === 'light-passes' && playState === 'running');
    while (!photo.isLit && !isUrgent() && performance.now() - start < 1500) await wait(50);
    while (isPassing()) await wait(50);
  },
  /** Leaves the moving page: only the photograph stays, where the styles have it. */
  settle() {
    photo.finish();
    box.removeAttribute('style');
    for (const layer of box.querySelectorAll(`${photo.isThere ? '.dark, ' : ''}.patch, .lit ~ i`)) layer.remove();
  },
  /**
   * Another paint, or the same one in another form (`isAgain`), when the
   * window has changed. With `isPassing`, a band of light uncovers it.
   */
  async change(name, { isPassing = false, isAgain = false } = {}) {
    if (!isAgain && name === (photo.next ?? photo.scheme)) return;
    photo.next = name;
    const layer = document.createElement('div'), old = [...box.querySelectorAll('.lit')];
    layer.className = 'lit next';
    layer.append(home.picture(`see-${name}`));
    box.insertBefore(layer, old.at(-1)?.nextSibling ?? null);
    // Meanwhile the reader may have chosen another one, or the picture may not come.
    const isThere = await layer.querySelector('img').decode().then(() => true, () => false);
    if (photo.next !== name || !isThere) {
      layer.remove();
      if (photo.next === name) photo.next = null;
      return;
    }
    if (isPassing) {
      const band = document.createElement('i');
      band.className = 'band passes';
      layer.after(band);
      layer.classList.add('passes');
      layer.classList.remove('next');
      await isSeen();
      const animations = [...layer.getAnimations(), ...band.getAnimations()];
      await Promise.all(animations.map(({ finished }) => finished.catch(() => {})));
      band.remove();
    }
    for (const element of old) element.remove();
    layer.className = 'lit';
    box.dataset.came = 'lit';
    photo.scheme = name;
    if (photo.next === name) photo.next = null;
  },
  /** The engine was pressed and is not drawn yet: its ruby answers. */
  flash() {
    const glow = box.querySelector('.ruby-glow');
    if (!glow || photo.scheme !== dataset.scheme) return;
    glow.style.display = 'block';
    glow.animate({ opacity: [0, 1, 0.8, 0] }, { duration: 900, easing: 'ease-out' })
      .onfinish = () => glow.style.removeProperty('display');
  },
};
