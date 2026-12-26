// Directly after the frame of the photograph, so that it runs before the
// first paint. The moving page opens in a dark studio, and its lights go on
// once: a light passes over the paint, four requests go in, the ruby lights
// and its red light goes down (home.css). A page of pictures shows the
// finished photograph at once.
{
  const home = window.ngxHome, { dataset } = document.documentElement;
  const photo = document.querySelector('.photo'), scheme = dataset.scheme;
  if (!('moving' in dataset)) {
    const lit = Object.assign(document.createElement('div'), { className: 'lit' });
    lit.append(home.picture(`see-${scheme}`));
    lit.querySelector('img').fetchPriority = 'high';
    photo.append(lit);
  } else {
    photo.append(home.picture('dark'));
    const dark = photo.querySelector('img');
    const turnOn = () => {
      if (home.litAt) return;
      home.litAt = performance.now();
      if (dataset.lights !== 'done') dataset.lights = 'on';
    };
    /** Puts the lit photograph and the layers of the lights over the dark one. */
    home.light = () => {
      if (photo.querySelector('.lit')) return;
      dark.onload = dark.onerror = null;
      dataset.lights ??= 'off';
      photo.append(home.picture('lights'));
      const images = [...photo.querySelectorAll('.lit img, .ruby-glow img')];
      Promise.all(images.map((image) => image.decode().catch(() => {}))).then(turnOn);
      setTimeout(turnOn, 9000);
    };
    // The ruby calms down last.
    photo.addEventListener('animationend', ({ animationName }) => {
      if (animationName === 'light-calms') dataset.lights = 'done';
    });
    // The dark photograph is small. It comes first, and the large one after it.
    if (dark.complete) home.light();
    else dark.onload = dark.onerror = home.light;
  }
}
