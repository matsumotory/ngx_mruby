// What a reader asks an agent for. The button of the header copies the text of
// the ask that fits what the page shows (film/remote.js), and a ticket comes
// out below it with the ways to go on. In the ruby at the end of the page, the
// reader chooses among all of them. The text itself is on a card, where the
// reader can change it. Nothing is sent from here.
const cards = [...document.querySelectorAll('.card')], ticket = document.querySelector('.ticket'), status = document.getElementById('ask-status');
const hand = document.querySelector('.handover'), choices = [...document.querySelectorAll('.names input')], says = [...hand.querySelectorAll('[data-say]')];
const chosen = () => choices.find(({ checked }) => checked).value;
const canPop = 'popover' in HTMLElement.prototype;
const isOpen = (sheet) => (canPop ? sheet.matches(':popover-open') : 'open' in sheet.dataset);
/** Opens or shuts a card or the ticket. A browser without popovers does the same with an attribute (ask.css). */
function turn(sheet, isOn, source) {
  if (isOpen(sheet) === isOn) return;
  if (canPop) return isOn ? sheet.showPopover({ source }) : sheet.hidePopover();
  const tell = (type) => sheet.dispatchEvent(Object.assign(new Event(type), { newState: isOn ? 'open' : 'closed' }));
  tell('beforetoggle');
  sheet.toggleAttribute('data-open', isOn);
  tell('toggle');
}
const fieldOf = (name) => document.getElementById(`text-${name}`);

/** The text of an ask, as it stands on its card. A reader's change can bring lines of its own. */
function textOf(name) {
  const field = fieldOf(name);
  if (!field.dataset.changed) return field.textContent;
  return field.innerText.replaceAll('\u00a0', ' ').replace(/\n{3,}/g, '\n\n').trim();
}
for (const card of cards) {
  const field = fieldOf(card.id.slice(5));
  field.addEventListener('input', () => { field.dataset.changed = ''; });
}

// ---- Handing over ----

/** Copies a text, and tells whether that was possible. */
async function copy(name) {
  try {
    await navigator.clipboard.writeText(textOf(name));
    status.textContent = '';
    setTimeout(() => { status.textContent = status.dataset.copied; }, 60);
    return true;
  } catch {
    // A browser that refuses the clipboard: the card, with its text selected
    const top = scrollY;
    turn(document.getElementById(`card-${name}`), true);
    fieldOf(name).focus({ preventScroll: true });
    getSelection()?.selectAllChildren(fieldOf(name));
    scrollTo({ top, behavior: 'instant' }); // Safari goes to a selection that was there before.
    status.textContent = status.dataset.select;
    return false;
  }
}
/** The links and buttons that go on with a text */
function lead(ways, name) {
  for (const link of ways.querySelectorAll('a[data-app]')) link.href = link.dataset.app + encodeURIComponent(textOf(name));
}
for (const button of document.querySelectorAll('[data-share]')) {
  if (!navigator.share) { button.hidden = true; continue; }
  button.addEventListener('click', () => {
    navigator.share({ text: textOf(button.closest('.card')?.id.slice(5) ?? (button.closest('.ticket') ? ticket.dataset.ask : chosen())) }).catch(() => {});
  });
}

/** A button says for a moment what has happened. */
function say(button) {
  const label = button.dataset.label ??= button.textContent;
  clearTimeout(button.timer);
  button.style.minWidth = `${button.getBoundingClientRect().width}px`;
  button.textContent = status.dataset.copied;
  button.timer = setTimeout(() => { button.textContent = label; }, 2400);
}

// ---- The button of the header, and the ticket ----

const pill = document.querySelector('.home-header .pill');
// The reader comes back to what was pressed. Safari does not give it the focus on its own.
for (const button of document.querySelectorAll('.home-header .pill, .handover .pill')) {
  button.addEventListener('click', () => button.focus({ preventScroll: true }));
}
let away;
function shutTicket() {
  clearTimeout(away);
  if (ticket.contains(document.activeElement)) pill.focus({ preventScroll: true });
  turn(ticket, false);
}
pill.setAttribute('role', 'button');
pill.addEventListener('click', async (event) => {
  event.preventDefault();
  const name = pill.dataset.ask === 'chosen' ? chosen() : pill.dataset.ask;
  if (!(await copy(name))) return;
  say(pill);
  shutTicket();
  ticket.dataset.ask = name;
  lead(ticket, name);
  turn(ticket, true, pill); // For the keyboard it is the next thing after the button.
  // A focus or a pointer on it keeps it there.
  const wait = () => { away = setTimeout(() => (ticket.matches(':hover, :focus-within') ? wait() : shutTicket()), 7000); };
  wait();
});
pill.addEventListener('keydown', (event) => {
  if (event.key !== ' ') return;
  event.preventDefault();
  pill.click();
});
for (const button of document.querySelectorAll('[data-read]')) {
  button.addEventListener('click', () => {
    const isOnTicket = ticket.contains(button), name = isOnTicket ? ticket.dataset.ask : chosen();
    shutTicket();
    (isOnTicket ? pill : button).focus({ preventScroll: true });
    turn(document.getElementById(`card-${name}`), true);
  });
}

// ---- In the ruby ----

const give = hand.querySelector('.pill'), words = hand.querySelector('[name="goal"]');
function choose() {
  for (const line of says) line.classList.toggle('now', line.dataset.say === chosen());
  lead(hand, chosen());
}
// A press leads into the field for the reader's own words. The arrow keys go on among the names.
let isPress = false;
for (const [type, isPointer] of [['pointerdown', true], ['keydown', false]]) {
  document.querySelector('.names').addEventListener(type, () => { isPress = isPointer; });
}
for (const choice of choices) choice.addEventListener('change', () => { choose(); if (chosen() === 'words' && isPress) words.focus({ preventScroll: true }); });
give.addEventListener('click', async () => {
  if (!(await copy(chosen()))) return;
  say(give);
  document.dispatchEvent(new Event('ngx:handed')); // The ruby answers (film/player.js).
});
// The reader's own words become the goal in the text for the agent.
const own = document.getElementById('card-words');
words.addEventListener('input', () => {
  const goal = words.value.trim();
  own.querySelector('.goal').textContent = `${goal ? own.dataset.goal + goal : own.dataset.noGoal}\n`;
  lead(hand, 'words');
});
words.addEventListener('keydown', ({ key }) => { if (key === 'Enter') give.click(); });
choose();

// ---- The cards, and the browser's history ----

// A card covers the page. So it is a step of its own in the browser's history:
// the step back closes it, and does not leave the page. It is open whenever
// the browser is at its step, also after a step forward.
let steps = 0; // back, that are on their way after a card has closed in another way
let place;     // where the reader is on the page
const here = () => cards.find(isOpen)?.id;
const isAt = (card) => history.state?.card === card;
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
  for (const other of cards) if (!isAt(other.id)) turn(other, false);
  const wanted = history.state?.card && document.getElementById(history.state.card);
  if (wanted) turn(wanted, true);
}
addEventListener('popstate', () => {
  if (!steps) return follow();
  steps--;
  if (!steps && !isAt(here())) history.pushState({ card: here() }, ''); // opened again in the meantime
  else if (!steps) stay();
});
const behind = document.querySelectorAll('.site-skip-link, .home-header, main, .home-footer');
for (const card of cards) {
  const name = card.id.slice(5), button = card.querySelector('[data-copy]');
  let from; // what had the focus before
  const update = () => {
    lead(card, name);
    if (chosen() === name) lead(hand, name);
  };
  fieldOf(name).addEventListener('input', update);
  card.addEventListener('beforetoggle', ({ newState }) => {
    if (newState !== 'open') return;
    from = document.activeElement;
    update();
  });
  card.addEventListener('toggle', ({ newState }) => {
    const isNowOpen = newState === 'open';
    for (const part of behind) part.inert = isNowOpen;
    if (isNowOpen) {
      card.querySelector('.shut-card').focus({ preventScroll: true });
      if (!isAt(card.id)) history.pushState({ card: card.id, place: scrollY }, '');
      place = scrollY;
      return;
    }
    if (isAt(card.id)) {
      steps++;
      place = scrollY; // The window can have changed below it.
      history.back();
    } else stay();
    from?.focus({ preventScroll: true });
  });
  card.addEventListener('click', ({ target }) => { if (target === card || (!canPop && target.closest('.shut-card'))) turn(card, false); });
  button.addEventListener('click', async () => { if (await copy(name)) say(button); });
}
addEventListener('keydown', (event) => {
  if (event.key !== 'Escape') return;
  const last = cards.find(isOpen) ?? (isOpen(ticket) && ticket);
  if (!last) return;
  event.preventDefault();
  if (last === ticket) shutTicket();
  else turn(last, false);
});
// A page that is loaded at the step of a card opens it.
addEventListener('load', () => setTimeout(() => {
  if (!history.state?.card || isAt(here())) return;
  scrollTo({ top: history.state?.place, behavior: 'instant' }); // Safari does not go back to a place that was under something open.
  follow();
}));
