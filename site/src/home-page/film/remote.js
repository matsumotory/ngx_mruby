// The two round buttons at the lower right, and the button of the header. One
// lets the page scroll by itself, and its ring shows how far it is. The other
// leads back to the start. The button of the header hands the reader the ask
// that fits what the page shows.
export function createRemote(element, pill) {
  const [run, top] = ['[data-run]', '[data-top]'].map((name) => element.querySelector(name)), first = document.querySelector('.watch');
  let shown = -1;
  const remote = {
    onRun: () => {}, onTop: () => {},
    /** idle, play or end */
    set(state) {
      if (element.dataset.state === state) return;
      element.dataset.state = state;
      run.setAttribute('aria-label', run.dataset[state]);
      run.title = run.dataset[state];
    },
    offer(ask) { pill.dataset.ask = ask; },
    show({ progress, away, isAtEnd }) {
      element.style.setProperty('--progress', progress.toFixed(3));
      pill.toggleAttribute('data-off', isAtEnd); // The same button stands in the ruby (home.css).
      if (element.dataset.state !== 'play') remote.set(isAtEnd ? 'end' : 'idle');
      if (away === shown) return;
      shown = away;
      element.style.setProperty('--away', away);
      element.toggleAttribute('data-away', away > 0.5);
    },
  };
  for (const button of [run, first]) button.addEventListener('click', () => remote.onRun());
  top.addEventListener('click', () => remote.onTop());
  return remote;
}
