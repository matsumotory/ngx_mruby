// What a reader asks an agent for. Everything that can be pressed for it,
// also in the first two acts, leads to one plate (AskPlate.astro): in the
// menu, which closes over the page like the cover of the engine, or at the
// end of the page. Nothing is sent from here: the reader copies a text, or
// opens it in an app.
const menu = document.getElementById('site__sidebar'), header = document.querySelector('header.header');
const menuButton = document.querySelector('button.site-menu-button');
const isWide = matchMedia('(min-width: 80em)');
const rowsOf = (plate) => [...plate.querySelectorAll('.ask')];

let opener; // what the reader pressed to open the menu, and comes back to
/** Where an element stands in the menu */
function topOf(element) {
  let top = 0;
  for (let at = element; at && at !== menu; at = at.offsetParent) top += at.offsetTop;
  return top;
}
/**
 * Opens the menu, at an ask, or for the reader to write or to choose one. A
 * reader who uses the keyboard gets the focus on a row, which shows it.
 */
function openMenu(name, { isWriting, isByKey }) {
  const plate = menu.querySelector('.ask-plate');
  for (const row of rowsOf(plate)) row.open = false;
  menu.showPopover();
  const row = name && document.getElementById(`menu-${name}`).closest('.ask');
  if (row) {
    row.open = true;
    row.querySelector(isByKey ? 'summary' : '.ask-text').focus({ preventScroll: true });
    if (!isWide.matches) menu.scrollTop = topOf(row) - 76; // below the edge of the cover (ask.css)
  } else (isWriting ? plate.querySelector('input') : isByKey ? plate.querySelector('.ask:not(.own) summary') : plate).focus({ preventScroll: true });
}
for (const link of document.querySelectorAll('a[data-ask]')) {
  link.setAttribute('role', 'button');
  link.addEventListener('click', (event) => {
    if (!menu.showPopover) return; // The link leads to the plate at the end of the page.
    event.preventDefault();
    opener = link;
    openMenu(link.dataset.ask, {
      // On a phone the keyboard would cover the rows. It comes when the reader presses the field.
      isWriting: link.classList.contains('tube') && matchMedia('(hover: hover)').matches,
      isByKey: event.detail === 0,
    });
  });
  link.addEventListener('keydown', (event) => {
    if (event.key !== ' ') return;
    event.preventDefault();
    link.click();
  });
}
// The menu covers the whole page. So it is a step of its own in the browser's
// history: the step back closes it, and does not leave the page. The menu is
// open whenever the browser is at that step, also after a step forward, or when
// the page is loaded there again.
let isStepping; // back, after the menu has closed in another way
let place; // where the reader is on the page
const isAtStep = () => Boolean(history.state?.menu);
const keepStep = () => { if (!isAtStep()) history.pushState({ menu: true, place: scrollY }, ''); };
/** With a step back, a browser can go to where the page was before that step, also in the next frame. */
function stay() {
  const top = place;
  if (top === undefined) return;
  const go = () => scrollTo({ top, behavior: 'instant' });
  go();
  requestAnimationFrame(go);
  place = undefined;
}
addEventListener('popstate', () => {
  if (menu.matches(':popover-open') === isAtStep()) isStepping && stay();
  else if (isAtStep()) menu.showPopover();
  else if (isStepping) keepStep();
  else menu.hidePopover();
  isStepping = false;
});
menu.addEventListener('toggle', ({ newState }) => {
  header.inert = menuButton.inert = newState === 'open'; // They are under the cover.
  if (newState === 'open') {
    keepStep();
    place = scrollY;
    const plate = menu.querySelector('.ask-plate');
    if (!opener) plate.focus({ preventScroll: true });
    return showOne(plate);
  }
  if (isAtStep()) {
    isStepping = true;
    history.back();
  } else stay();
  menu.scrollTop = 0;
  const back = opener ?? menuButton;
  opener = null;
  setTimeout(() => back.focus({ preventScroll: true })); // The page can take the focus again after this event.
});
// In a window that changes, page.js takes the page to the same part again.
addEventListener('resize', () => setTimeout(() => { if (place !== undefined) place = scrollY; }, 500));
// Safari does not go back to a place that was under an open menu.
addEventListener('load', () => setTimeout(() => {
  if (!isAtStep()) return;
  scrollTo({ top: history.state.place, behavior: 'instant' });
  menu.showPopover();
}));

/** In a wide window the text of one ask always stands beside the rows. */
function showOne(plate) {
  const rows = rowsOf(plate).filter((row) => !row.hidden);
  if (isWide.matches && !rows.some((row) => row.open)) rows.find((row) => !row.matches('.own')).open = true;
}

for (const plate of document.querySelectorAll('.ask-plate')) {
  const status = plate.querySelector('[role="status"]'), form = plate.querySelector('form'), own = plate.querySelector('.own');
  const scroller = menu.contains(plate) ? menu : document.documentElement;

  // When a row opens, the open one above it closes. The pressed row stays where it is.
  for (const summary of plate.querySelectorAll('summary')) {
    summary.addEventListener('click', (event) => {
      const row = summary.parentElement;
      if (isWide.matches && row.open) return event.preventDefault();
      const { top } = summary.getBoundingClientRect();
      requestAnimationFrame(() => { scroller.scrollTop += Math.round(summary.getBoundingClientRect().top - top); });
    });
  }

  // The two apps take a text in this form (scripts/lib/page-actions.mjs).
  for (const link of plate.querySelectorAll('a[data-app]')) {
    link.href = link.dataset.app + encodeURIComponent(link.closest('.ask-body').querySelector('.ask-text').textContent);
  }

  // In a wide window the open text stands beside the rows. With a larger text it can be higher than they are.
  const list = plate.querySelector('.asks');
  const fit = new ResizeObserver(([{ target }]) => {
    if (target.offsetHeight) list.style.minHeight = isWide.matches ? `${target.offsetHeight}px` : '';
  });
  for (const row of rowsOf(plate)) {
    row.addEventListener('toggle', () => {
      if (!row.open) return;
      // For a browser that does not know that the rows of one name exclude each other
      for (const other of rowsOf(plate)) if (other !== row) other.open = false;
      fit.disconnect();
      fit.observe(row.querySelector('.ask-body'));
    });
    if (row.open) fit.observe(row.querySelector('.ask-body'));
  }

  let end = () => {};
  /** Copies a text, and says in the label of its button what happened. */
  async function copy(button) {
    end();
    const text = document.getElementById(button.dataset.copy), label = button.querySelector('span'), idle = label.textContent;
    const say = (state, word, message = word) => {
      const { width, height } = button.getBoundingClientRect();
      Object.assign(button.style, { minWidth: `${width}px`, minHeight: `${height}px` });
      button.dataset.state = state;
      label.textContent = word;
      status.textContent = message;
    };
    let timer;
    end = () => {
      clearTimeout(timer);
      end = () => {};
      delete button.dataset.state;
      button.removeAttribute('style');
      label.textContent = idle;
      status.textContent = '';
    };
    const mine = end;
    try {
      await navigator.clipboard.writeText(text.textContent);
      if (end !== mine) return;
      say('done', status.dataset.copied);
      timer = setTimeout(mine, 2000);
    } catch {
      // Select the text for the reader to copy.
      say('failed', status.dataset.failed, status.dataset.select);
      text.focus();
      getSelection()?.selectAllChildren(text);
    }
  }
  for (const button of plate.querySelectorAll('button[data-copy]')) button.addEventListener('click', () => copy(button));
  document.addEventListener('pointerdown', ({ target }) => { if (!plate.contains(target)) end(); });

  // The reader's own words become the goal in the text for the agent.
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const { first, goal, open, rest } = JSON.parse(form.dataset.own), words = form.elements.goal.value.trim();
    const lines = [first, words ? goal + words : open, ...rest];
    own.querySelector('.ask-text').replaceChildren(...lines.flatMap((line, i) => {
      const span = document.createElement('span');
      span.className = line.startsWith('- ') ? 'line item' : 'line';
      span.textContent = line;
      return i ? ['\n', span] : [span];
    }));
    own.hidden = false;
    own.open = true;
    copy(own.querySelector('button'));
  });
  isWide.addEventListener('change', () => showOne(plate));
}
