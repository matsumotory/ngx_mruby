// Directly after the frame of the photograph, so that it runs before the first
// paint. The title and the button are there from the first paint on, and the
// photograph as soon as it has come. When it is there, a light passes over it
// once and the ruby glows (home.css). A page of pictures shows the photograph
// without them. A photograph that does not come leaves the small blurred one of
// the HTML.
{
  const home = window.ngxHome, { dataset } = document.documentElement, photo = document.querySelector('.photo');
  // In the head, Safari can still give the height of the window without its bars.
  home.markLow();
  photo.addEventListener('load', ({ target }) => {
    if (target.closest('.lit:not(.next)')) photo.dataset.came = 'lit';
  }, true);
  const lit = Object.assign(document.createElement('div'), { className: 'lit' });
  lit.append(home.picture(`see-${dataset.scheme}`));
  const image = lit.querySelector('img');
  image.fetchPriority = 'high';
  photo.append(lit);
  if (!('film' in dataset)) dataset.lights = 'done';
  else {
    home.askForFilm(); // after the photograph
    // The glow of the ruby is the last one.
    photo.addEventListener('animationend', ({ animationName }) => {
      if (['light-glows', 'light-leaves'].includes(animationName)) dataset.lights = 'done';
    });
    /** Until the photograph is there, or known not to come */
    home.photograph = Promise.race([image.decode().then(() => true, () => false), new Promise((resolve) => { setTimeout(resolve, 9000); })]);
    home.photograph.then((isThere) => {
      if (isThere) photo.dataset.came = 'lit';
      if (isThere && !dataset.lights) photo.append(home.picture('lights'));
      dataset.lights ??= isThere ? 'on' : 'done';
    });
  }
}
