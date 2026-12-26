// The rendered pictures of the home pages, and which file a window takes.
//
// Every picture is there in some forms for windows of another shape, such as
// stills/see-pc-midnight-1536.avif, and the large ones in some widths. As
// WebP, for a browser without AVIF, there is one width of each.
//
// The first act has a third form for a tall window that is not high enough
// for the tall photograph and the title: the wide one without its sides
// (`short`). No media query knows such a window, because a phone's browser
// changes the height of the window with its bars. head.js finds it, and takes
// the template with `-low` in its name.
const FILES = import.meta.glob(['./stills/*.{avif,webp}', '!./stills/seed-*'], { eager: true, query: '?url&no-inline', import: 'default' });

export const TALL = '(max-aspect-ratio: 4/5)';
// The forms of each kind of picture: the name, the window that takes it, its
// widths as AVIF, the width as WebP, and how wide it is on the screen. A
// picture covers its act, so in a low window it is wider than the window.
// The last form has no condition.
const PATCH = [['phone', TALL], ['pc', null]], LOW_PATCH = [['pc', null]];
const FORMS = {
  see: [
    ['phone', TALL, [804, 1206], 804, 'max(100vw, 42.8vh)'],
    ['pc', null, [1536, 2304, 2880], 2304, 'max(100vw, 213.3vh)'],
  ],
  'see-low': [['short', null, [960, 1440, 1800], 1440, '(min-width: 600px) 136vw, 120vw']],
  // Before the lights go on. It is dark and there for a second, so it is small.
  dark: [
    ['phone', TALL, [804], 804, 'max(100vw, 42.8vh)'],
    ['pc', null, [1536], 1536, 'max(100vw, 213.3vh)'],
  ],
  'dark-low': [['short', null, [960], 960, '120vw']],
  // Parts of the first picture: the ruby without its light, the ruby at its
  // brightest, and the way of the red light without the light
  gem0: PATCH, gem1: PATCH, beam0: PATCH, 'gem0-low': LOW_PATCH, 'gem1-low': LOW_PATCH, 'beam0-low': LOW_PATCH,
  // `short` is as high as the window of a phone with the bars of its browser.
  decide: [
    ['phone', '(max-aspect-ratio: 1/2)', [804, 1206], 804, 'max(100vw, 46vh)'],
    ['short', TALL, [804, 1206], 804, 'max(100vw, 58.7vh)'],
    ['pc', null, [1280, 1920], 1280, 'max(100vw, 160vh)'],
  ],
  // `bare` has no large words on the cover, for the windows that would cut them.
  hand: [
    ['phone', TALL, [804, 1206], 804, 'max(100vw, 46.3vh)'],
    ['bare', '(max-aspect-ratio: 13/10), (min-aspect-ratio: 41/20)', [1536, 2304], 1536, 'max(100vw, 161.5vh)'],
    ['pc', null, [1536, 2304, 2880], 2304, 'max(100vw, 161.5vh)'],
  ],
};

/**
 * The files of a picture, such as `see-*-midnight`, with a * for the form:
 * the sources of a <picture>, and the attributes of its <img>. `isLow` takes
 * the forms for a low window.
 */
export function pictureOf(name, isLow = false) {
  const file = (form, width, type) => {
    const path = `stills/${name.replace('*', form)}${width ? `-${width}` : ''}.${type}`;
    if (!FILES[`./${path}`]) throw new Error(`src/home-page/${path} is missing`);
    return FILES[`./${path}`];
  };
  const kind = name.split('-')[0], forms = FORMS[isLow ? `${kind}-low` : kind];
  const sources = forms.flatMap(([form, media, widths, fallback, sizes], i) => [
    {
      media, type: 'image/avif', sizes: widths && sizes,
      srcset: (widths ?? [null]).map((width) => file(form, width, 'avif') + (width ? ` ${width}w` : '')).join(', '),
    },
    // The <img> is the WebP picture of the last form.
    ...(i < forms.length - 1 ? [{ media, type: 'image/webp', srcset: file(form, fallback, 'webp') }] : []),
  ]);
  const [form, , , fallback] = forms.at(-1);
  return { sources, img: { src: file(form, fallback, 'webp') } };
}

/** Small blurred pictures that stand in the HTML until the large ones are there, as data URLs */
export const seeds = import.meta.glob('./stills/seed-*.webp', { eager: true, query: '?inline', import: 'default' });
