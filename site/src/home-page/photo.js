// The photograph of the first screen: the end of its lights, and another paint.
// How it goes over into the film is a matter of film/photo-way.js.
const root = document.documentElement, { dataset } = root, home = window.ngxHome;
const box = document.querySelector('.photo');

/** Two frames: what has changed is on the screen. */
const isSeen = () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));

export const photo = {
  scheme: dataset.scheme,
  /** The lit photograph is there, and not only the dark or the small blurred one. */
  get isThere() { return box.dataset.came === 'lit'; },
  /** Shows the end of the lights at once. */
  finish() {
    dataset.lights = 'done';
    home.light?.();
  },
  /** Leaves the film: only the photograph stays, where the styles have it. */
  settle() {
    photo.finish();
    for (const part of [box, document.querySelector('.see .behind')]) part.removeAttribute('style');
    box.removeAttribute('data-moves');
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
};
