// Runs in the head, before the styles and the first paint, and decides how
// the page is laid out in this window. The html element carries it:
//
//   data-home-script   scripts run: the buttons and the paints work
//   data-film          the page is one film that follows the scroll position.
//                      Without it, the parts of the page stand below each
//                      other with their pictures.
//   data-low           a tall window that is not high enough for the tall
//                      photograph with the title below it
//   data-lights        the first screen: 'off', 'on' while its lights go on, 'done'
//   data-came          on the frame of the photograph: 'dark' or 'lit', the
//                      best one that is there. Without it, the small blurred
//                      picture of the HTML stays (lights.js).
//   data-scheme        the paint
//
// window.ngxHome is what this script and the modules of the page share.
{
  const root = document.documentElement, { dataset } = root;
  const isTall = matchMedia('(max-aspect-ratio: 17/20)');
  // Fills the places that wait for their picture, once.
  const fill = () => {
    for (const template of document.querySelectorAll('template[data-still]')) template.replaceWith(template.content.cloneNode(true));
  };
  const home = window.ngxHome = {
    /**
     * A length of CSS in pixels. svh and lvh are the window with and without
     * the bars of a phone's browser: they stay the same while the bars come
     * and go.
     */
    pixels: (length) => {
      const rule = document.createElement('i');
      rule.style.cssText = `position: absolute; height: ${length}`;
      root.append(rule);
      const height = rule.offsetHeight || innerHeight;
      rule.remove();
      return height;
    },
    /** The film needs 35rem, 560px with the usual size of text. */
    isHigh: () => home.pixels('100lvh') >= 35 * parseFloat(getComputedStyle(root).fontSize),
    /** Marks a low window. Gives whether it is one. */
    markLow: () => {
      const isLow = isTall.matches && innerWidth / home.pixels('100svh') > 0.473;
      root.toggleAttribute('data-low', isLow);
      return isLow;
    },
    /** A picture that waits in a template, in the form for this window */
    picture: (name) => {
      const find = (key) => document.querySelector(`template[data-picture="${key}"]`);
      return (('low' in dataset && find(`${name}-low`)) || find(name)).content.cloneNode(true);
    },
    /** Puts the pictures of the other parts in their places. */
    showStills: fill,
    isStarted: false, // set by page.js
  };
  // Without the module, for example on a bad connection, the page is the one without scripts.
  const giveUp = () => {
    if (home.isStarted) return;
    delete dataset.homeScript;
    delete dataset.film;
    dataset.lights = 'done';
    home.light?.();
    home.showStills();
    // The asks that a browser without scripts shows (Handover.astro)
    const asks = document.querySelector('noscript[data-asks]');
    if (asks) asks.outerHTML = asks.textContent;
  };
  addEventListener('load', giveUp);
  setTimeout(giveUp, 9000);

  // A picture that does not come leaves what is below it, and not the mark of
  // a broken picture, which WebKit draws in its place.
  addEventListener('error', ({ target }) => {
    if (target.matches?.('.home [data-paint] img')) target.hidden = true;
  }, true);

  dataset.homeScript = '';
  const isLow = home.markLow();
  const isCalm = matchMedia('(prefers-reduced-motion: reduce)').matches || navigator.connection?.saveData;
  if (!isCalm && 'VideoDecoder' in window && home.isHigh()) {
    dataset.film = '';
    // The first picture is asked for before the styles are there.
    const [imageSrcset, imageSizes] = DARK[isLow ? 'low' : isTall.matches ? 'tall' : 'wide'];
    const link = Object.assign(document.createElement('link'), {
      rel: 'preload', as: 'image', type: 'image/avif', imageSrcset, imageSizes, fetchPriority: 'high',
    });
    document.head.append(link);
  }
}
