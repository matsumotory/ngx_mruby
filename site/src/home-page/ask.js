// What a reader talks over with an agent. Every button that hands over an ask opens its
// card (AskCards.astro): there the reader sees the text, can change it, and copies
// it or opens an app with it. The button of the header opens the list of all
// topics. Nothing is sent from here.
const cards = [...document.querySelectorAll('.card')], status = document.getElementById('ask-status');
const canPop = 'popover' in HTMLElement.prototype;
const isOpen = (sheet) => (canPop ? sheet.matches(':popover-open') : 'open' in sheet.dataset);
/** Opens or shuts a card. A browser without popovers does the same with an attribute (ask.css). */
function turn(sheet, isOn) {
  if (isOpen(sheet) === isOn) return;
  if (canPop) return isOn ? sheet.showPopover() : sheet.hidePopover();
  const tell = (type) => sheet.dispatchEvent(Object.assign(new Event(type), { newState: isOn ? 'open' : 'closed' }));
  tell('beforetoggle');
  sheet.toggleAttribute('data-open', isOn);
  tell('toggle');
}

const fieldOf = (card) => card.querySelector('.ask-text');
/** The text of an ask, line by line, as it stands on its card. What a reader writes over a line can take the end of the line with it. */
const textOf = (card) => [...fieldOf(card).childNodes].map((line) => line.textContent.replace(/\n$/, '')).join('\n').replaceAll('\u00a0', ' ').trim();

// ---- What a card does with its text ----

/** Copies a text, and tells whether that was possible. */
async function copy(card) {
  try {
    await navigator.clipboard.writeText(textOf(card));
    status.textContent = '';
    setTimeout(() => { status.textContent = status.dataset.copied; }, 60);
    return true;
  } catch {
    // A browser that refuses the clipboard: the text is selected.
    fieldOf(card).focus({ preventScroll: true });
    getSelection()?.selectAllChildren(fieldOf(card));
    status.textContent = status.dataset.select;
    return false;
  }
}
/** A button says for a moment what has happened. */
function say(button) {
  const label = button.dataset.label ??= button.textContent;
  clearTimeout(button.timer);
  button.textContent = status.dataset.copied;
  button.timer = setTimeout(() => { button.textContent = label; }, 2400);
}
/** A phone sends the text to one of its apps, and a computer opens one of two. */
const canSend = Boolean(navigator.share) && !matchMedia('(min-width: 641px) and (hover: hover)').matches;
let isHanded = false; // The ruby answers when the card is closed (film/player.js).
for (const card of cards.filter(fieldOf)) {
  const field = fieldOf(card), button = card.querySelector('[data-copy]'), share = card.querySelector('[data-share]'), apps = card.querySelectorAll('a[data-app]');
  /** The links open an app with the text. */
  const lead = () => { for (const link of apps) link.href = link.dataset.app + encodeURIComponent(textOf(card)); };
  lead();
  field.addEventListener('input', () => { field.dataset.changed = ''; lead(); });
  button.addEventListener('click', async () => { if (await copy(card)) { say(button); isHanded = true; } });
  for (const link of apps) link.addEventListener('click', () => { isHanded = true; });
  // The first press on the line of the reader's own words takes what stands there, so that the words are written over it.
  const goal = field.querySelector('.goal'), last = goal?.lastChild; // with the end of the line, which stays
  goal?.addEventListener('click', () => {
    if (!('changed' in field.dataset)) getSelection().setBaseAndExtent(goal, 0, last, last.data.trimEnd().length);
  });
  const row = share.parentElement, list = row.querySelector('.apps');
  const spread = (isOn) => {
    const [goes, comes] = isOn ? [button, list] : [list, button];
    if (goes.contains(document.activeElement)) share.focus({ preventScroll: true }); // Safari leaves the focus where it was before the press.
    row.toggleAttribute('data-apps', isOn);
    [goes.inert, comes.inert] = [true, false];
    if (!('inert' in HTMLElement.prototype)) [goes.style.visibility, comes.style.visibility] = ['hidden', ''];
    share.setAttribute('aria-expanded', isOn);
  };
  if (!canSend) {
    share.title = share.dataset.appsLabel;
    share.setAttribute('aria-label', share.title);
    share.setAttribute('aria-controls', list.id);
    spread(false);
    card.addEventListener('beforetoggle', ({ newState }) => { if (newState === 'open') spread(false); });
  }
  share.addEventListener('click', () => {
    if (canSend) navigator.share({ text: textOf(card) }).then(() => { isHanded = true; }, () => {});
    else spread(!('apps' in row.dataset));
  });
}

// ---- The cards, and the browser's history ----

// A card covers the page. So it is a step of its own in the browser's history:
// the step back closes it, and does not leave the page. It is open whenever
// the browser is at its step, also after a step forward.
let steps = 0; // back, that are on their way after a card has closed in another way
let place;     // where the reader is on the page
let origin;    // what had the focus before the first card
let isNext = false; // A card takes the place of another one.
const here = () => cards.find(isOpen);
const isAt = (card) => Boolean(card) && history.state?.card === card.id;
/** Opens the card of an ask. From the list it takes the place of the list, and the step back leads to the page. */
function open(name) {
  const card = document.getElementById(`card-${name}`), before = here();
  if (before === card) return;
  isNext = Boolean(before);
  if (isNext) {
    history.replaceState({ card: card.id, place }, '');
    turn(before, false);
  }
  turn(card, true);
  isNext = false;
}
for (const button of document.querySelectorAll('[data-open]')) {
  button.addEventListener('click', (event) => {
    event.preventDefault();
    if (!here()) button.focus({ preventScroll: true }); // Safari does not give it the focus on its own, and the reader comes back to it.
    open(button.dataset.open);
  });
}
const pill = document.querySelector('.home-header .pill');
pill.setAttribute('role', 'button');
pill.addEventListener('keydown', (event) => {
  if (event.key !== ' ') return;
  event.preventDefault();
  pill.click();
});
/** With a step back, a browser can go to where the page was before that step, also in the next frame. */
function stay() {
  const top = place;
  if (top === undefined) return;
  const go = () => scrollTo({ top, behavior: 'instant' });
  go();
  requestAnimationFrame(go);
  place = undefined;
}
function follow() {
  for (const other of cards) if (!isAt(other)) turn(other, false);
  const wanted = history.state?.card && document.getElementById(history.state.card);
  if (wanted) turn(wanted, true);
}
addEventListener('popstate', () => {
  if (!steps) return follow();
  steps--;
  if (steps) return;
  if (here() && !isAt(here())) history.pushState({ card: here().id }, ''); // opened again in the meantime
  else stay();
});
const behind = document.querySelectorAll('.site-skip-link, .home-header, main, .home-footer');
for (const card of cards) {
  card.addEventListener('beforetoggle', ({ newState }) => {
    if (newState === 'open' && !isNext) origin = document.activeElement;
  });
  card.addEventListener('toggle', ({ newState }) => {
    const isNowOpen = newState === 'open';
    if (!isNowOpen && here()) return; // Another card has taken its place.
    for (const part of behind) part.inert = isNowOpen;
    if (isNowOpen) {
      card.querySelector('.shut-card').focus({ preventScroll: true });
      if (!isAt(card)) history.pushState({ card: card.id, place: scrollY }, '');
      place = scrollY;
    } else {
      if (isAt(card)) {
        steps++;
        place = scrollY; // The window can have changed below it.
        history.back();
      } else stay();
      origin?.focus({ preventScroll: true });
    }
    window.ngxHome.isCovered = isNowOpen;
    document.dispatchEvent(new CustomEvent('ngx:card', { detail: isNowOpen }));
    if (!isNowOpen && isHanded) document.dispatchEvent(new Event('ngx:handed'));
    if (!isNowOpen) isHanded = false;
  });
  card.addEventListener('click', ({ target }) => { if (target === card || (!canPop && target.closest('.shut-card'))) turn(card, false); });
}
addEventListener('keydown', (event) => {
  // An input method takes its own words back with this key. Safari may send the key
  // after the end of the composition, with the code 229.
  if (event.key !== 'Escape' || event.isComposing || event.keyCode === 229 || !here()) return;
  event.preventDefault();
  turn(here(), false);
});
// A page that is loaded at the step of a card opens it.
addEventListener('load', () => setTimeout(() => {
  if (!history.state?.card || isAt(here())) return;
  scrollTo({ top: history.state?.place, behavior: 'instant' }); // Safari does not go back to a place that was under something open.
  follow();
}));
