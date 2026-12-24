// The first picture, once, in 4.2 seconds (site/DESIGN.md, "The pictures of
// the home page"). The tangled lines come into order while the ring closes,
// then three requests run and one of them turns back. The HTML holds the
// finished picture: this script only starts from an earlier state and ends
// in it. It runs inline directly after the picture, before the first paint,
// with the functions of geom.js (Home.astro joins the two).
// The gray lines are the one thing on the site whose shape a script writes
// (their d); everything else is transform, opacity and a dash.
const art = [...document.querySelectorAll('.art.first')].find((e) => e.getClientRects().length);
if (art && art.animate && !document.hidden && matchMedia('(prefers-reduced-motion: no-preference)').matches) {
  const END = 4200;
  const v = art.classList.contains('tall'), c = v ? TALL : WIDE;
  const all = (q) => [...art.querySelectorAll(q)];
  const lines = all('.many path'), dots = all('.dot'), one = all('.one');
  const last = lines.map((e) => e.getAttribute('d'));
  const play = (q, frames, delay, duration) => all(q).forEach((e) => e.animate(frames, { delay, duration, easing: 'cubic-bezier(.4,0,.1,1)', fill: 'backwards' }));
  play('.ring', [{ transform: v ? 'scale(2.6,3.6)' : 'scale(3,2.4)', opacity: 0 }, { opacity: 1, offset: .3 }, { transform: 'none' }], 0, 1700);
  play('.tube,.nginx,.ruby', [{ opacity: 0 }, { opacity: 1 }], 900, 700);
  // Each request: when it starts, reaches the ring and ends. The ring is at
  // RING of its way, and it waits there for a moment.
  const times = [[1700, 2250, 3000], [2050, 2600, 3350], [2400, 2950, 3900]], RING = .56;
  const length = one.map((g) => g.lastChild.getTotalLength());
  times.forEach(([, ring, end], i) => {
    play('.end-' + i, [{ opacity: 0 }, { opacity: 1 }], end - 80, 200);
    play('.ring', [{ transform: 'none' }, { transform: 'scale(1.05)', offset: .4 }, { transform: 'none' }], ring - 60, 300);
    dots[i].setAttribute('r', v ? 5 : 8);
  });
  let start, tidy;
  const draw = (t) => {
    if (t < 1750) lines.forEach((e, i) => e.setAttribute('d', path(strand(c, i, Math.max(0, (t - 250) / 1450)), v)));
    else if (!tidy) {
      tidy = true;
      lines.forEach((e, i) => e.setAttribute('d', last[i]));
    }
    times.forEach(([from, ring, end], i) => {
      const x = RING * smooth((t - from) / (ring - from)) + (1 - RING) * smooth((t - ring - 130) / (end - ring - 130));
      const [cut, line] = [one[i].firstChild, one[i].lastChild], p = line.getPointAtLength(length[i] * x);
      line.style.strokeDasharray = x < 1 ? `${x},2` : '';
      cut.style.strokeDasharray = x < 1 ? `${length[i] * x},9999` : '';
      one[i].style.opacity = x ? '' : 0;
      dots[i].setAttribute('cx', p.x);
      dots[i].setAttribute('cy', p.y);
      dots[i].style.opacity = x > 0 && x < 1 ? 1 : 0;
    });
  };
  draw(0);
  requestAnimationFrame(function frame(t) {
    start ??= t;
    draw(t - start);
    if (t - start < END) requestAnimationFrame(frame);
  });
}
