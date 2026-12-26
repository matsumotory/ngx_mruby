// The three copy buttons. The pressed one says what happened in its own
// label, in a box of the same size, and a status message says it to screen
// readers. Nothing on the page moves.
const status = document.getElementById('home-status'), header = document.querySelector('header.header');
const closeAll = [];
/** Keeps the prompt over the page between the header and the lower edge of the window. The page does not move. */
function place(shown) {
  if (!shown || shown.hidden) return;
  shown.style.translate = '';
  const top = Math.max(12, header.getBoundingClientRect().bottom + 12), end = innerHeight - 20;
  shown.style.setProperty('--room', `${end - top}px`);
  const box = shown.getBoundingClientRect(), way = Math.max(top - box.top, Math.min(0, end - box.bottom));
  shown.style.translate = `0 ${Math.round(way)}px`;
}
for (const button of document.querySelectorAll('.home button[data-copy]')) {
  const source = document.getElementById(button.dataset.copy);
  // The first button also shows the copied prompt, over the page.
  const shown = button.dataset.shown ? document.getElementById(button.dataset.shown) : null;
  const text = shown?.querySelector('.home-prompt') ?? source;
  const label = button.querySelector('span');
  const idle = label && [...label.childNodes];
  let timer;
  const say = (state, word, message = word) => {
    const { width, height } = button.getBoundingClientRect();
    if (label) {
      Object.assign(button.style, { width: `${width}px`, height: `${height}px` });
      label.textContent = word;
    }
    button.dataset.state = state;
    status.textContent = message;
  };
  const restore = () => {
    clearTimeout(timer);
    if (!button.dataset.state) return;
    delete button.dataset.state;
    button.removeAttribute('style');
    if (label) label.replaceChildren(...idle);
    status.textContent = '';
  };
  const close = () => {
    restore();
    if (!shown || shown.hidden) return;
    if (shown.contains(document.activeElement)) button.focus();
    shown.hidden = true;
  };
  closeAll.push(close);
  button.addEventListener('click', async () => {
    for (const end of closeAll) end();
    if (shown) shown.hidden = false;
    place(shown);
    try {
      await navigator.clipboard.writeText(source.textContent);
      say('done', status.dataset.copied);
      timer = setTimeout(restore, 2000);
    } catch {
      // Select the text for the reader to copy, where it stands.
      say('failed', status.dataset.failed, status.dataset.select);
      text.focus({ preventScroll: !!shown });
      getSelection()?.selectAllChildren(text);
    }
  });
  if (shown) addEventListener('resize', () => place(shown));
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') close();
  });
  // The prompt and a failure stay until the reader goes on.
  for (const type of ['click', 'focusin']) {
    document.addEventListener(type, (event) => {
      if (![button, shown ?? text].some((e) => e.contains(event.target))) close();
    });
  }
}
