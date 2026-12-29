// Runs in the head, before the styles and the first paint, and decides how
// the page is laid out in this window. The html element carries it:
//
//   data-home-script   scripts run: the buttons and the paints work
//   data-film          the page is one film that follows the scroll position.
//                      Without it, the parts of the page stand below each
//                      other with their pictures.
//   data-low           a tall window that is not high enough for the tall
//                      photograph with the title below it
//   data-lights        the first screen: 'on' while a light passes over the
//                      photograph, then 'done'
//   data-came          on the frame of the photograph: 'lit' when it is there.
//                      Until then one sees the small blurred picture of the
//                      HTML (lights.js).
//   data-loading       the first screen waits until all pictures of the way
//                      are there (page.js), then 'over' for its last light
//   data-wanted        the reader has pressed the button meanwhile
//   data-scheme        the paint
//
// window.ngxHome is what this script and the modules of the page share.
{
  const root = document.documentElement, { dataset } = root;
  const isTall = matchMedia('(max-aspect-ratio: 17/20)');
  // When a tablet is turned, Safari tells the new size of the window before its shape, for which it still has the old
  // answer then. So everything that depends on them looks once more.
  isTall.addEventListener('change', () => setTimeout(() => dispatchEvent(new Event('resize'))));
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
    /** The host of the pictures of the film, or '' for that of the page, as for a copy of it elsewhere (film/index.js) */
    media: window.ngxMedia ?? (location.origin === SITE ? MEDIA : ''),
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
    delete dataset.loading;
    dataset.lights = 'done';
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
  home.markLow();
  const isCalm = matchMedia('(prefers-reduced-motion: reduce)').matches || navigator.connection?.saveData;
  if (!isCalm && 'VideoDecoder' in window && home.isHigh()) {
    dataset.film = '';
    // Whoever comes back to a place further down, or by a link to the asks, goes on from there at once.
    let place = 0;
    try { place = performance.getEntriesByType('navigation')[0].type !== 'navigate' && Number(sessionStorage.getItem('ngx-place')); } catch { /* The browser keeps nothing for the page. */ }
    if (!('ngxEarly' in window) && location.hash !== '#agent' && !place) dataset.loading = '';
    // A press on the button counts from the first paint on: the run begins when all pictures are there (page.js). Safari on
    // iOS gives no click for a tap while something on the page changes.
    for (const press of ['click', 'pointerup']) addEventListener(press, ({ target }) => { if (dataset.loading === '' && target.closest?.('.watch')) dataset.wanted = ''; });
    if (home.media) document.head.append(Object.assign(document.createElement('link'), { rel: 'preconnect', href: home.media, crossOrigin: '' }));
    /**
     * Asks for the scripts of the film and for the list of its pictures together, and not for one after the other.
     * No picture of it is asked for before the photograph is there (page.js).
     */
    home.askForFilm = () => {
      const form = isTall.matches ? 'phone' : 'pc';
      for (const href of MODULES[form] ?? []) document.head.append(Object.assign(document.createElement('link'), { rel: 'modulepreload', href, fetchPriority: 'low' }));
      home.index = { form, answer: fetch(INDEX[form]).catch(() => null) };
    };
  }
}
