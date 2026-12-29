// The two round buttons at the lower right. One lets the page scroll by
// itself, and its ring shows how far it is. The other leads back to the start.
export function createRemote(element) {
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
    show({ progress, away, isAtEnd }) {
      element.style.setProperty('--progress', progress.toFixed(3));
      if (element.dataset.state !== 'play') remote.set(isAtEnd ? 'end' : 'idle');
      if (away === shown) return;
      shown = away;
      element.style.setProperty('--away', away);
      element.toggleAttribute('data-away', away > 0.5);
    },
  };
  for (const button of [run, first]) button.addEventListener('click', () => remote.onRun(button === first));
  top.addEventListener('click', () => remote.onTop());
  return remote;
}
