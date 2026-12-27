// The HTML of the words of the home pages (text.mjs): where a line may break,
// and the spaces between large letters.
const escape = (text) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

// Large words would seem to start at different edges, because a face leaves a
// space before each letter: for ト it is a third of the letter. These are the
// spaces of Zen Kaku Gothic New 500, in em. home.css takes them back.
const BEFORE = {
  A: 0.014, C: 0.044, M: 0.076, R: 0.076, S: 0.050, i: 0.067, m: 0.063, n: 0.067, s: 0.032, t: 0.026,
  ト: 0.400, モ: 0.094, 予: 0.050, 振: 0.035, 選: 0.035,
};
// Kana stand in the middle of equal squares. In the title, these get closer to the next one, in em.
const CLOSER = { ー: 0.20, ウ: 0.13, ェ: 0.11, ト: 0.10, 動: 0.07, 書: 0.07, く: 0.05 };
const LATIN = 1.05; // the size of Latin words beside kana (home.css)

function setIn(line, factor = 1) {
  if (!(line[0] in BEFORE)) throw new Error(`typeset.mjs does not know the space before ${line[0]} (${line})`);
  return `--set-in: ${+(BEFORE[line[0]] * factor).toFixed(3)}`;
}

/** A line of the title */
export function titleLine(line, lang) {
  if (lang !== 'ja') return `<span class="phrase" style="${setIn(line)}">${escape(line)}</span>`;
  const isLatin = /^[A-Za-z]/.test(line);
  const letters = line.replace(/[A-Za-z]+|[^A-Za-z]/g, (part) => {
    if (part === '|') return '<wbr>';
    if (/^[A-Za-z]/.test(part)) return `<span class="latin">${part}</span>`;
    return part in CLOSER ? `<span class="kern" style="--kern: ${CLOSER[part]}">${part}</span>` : part;
  });
  return `<span class="phrase" style="${setIn(line, isLatin ? LATIN : 1)}">${letters}</span>`;
}

/** A line of the heading of a scene, with what follows its last word */
export const headingLine = (line, after = '') =>
  `<span class="phrase" style="${setIn(line)}">${escape(line)}${after}</span>`;

/** Words that stay on one line while there is room for them (home.css) */
const together = (words) => `<span class="together">${escape(words.replaceAll('~', ' '))}</span>`;

/**
 * The text of an ask (asks.mjs): each line stands on its own, and breaks at its
 * marks, or in a URL after a slash. The line breaks between them are copied.
 */
export const askLines = (lines) => lines.map((line) => {
  const html = escape(line).replaceAll('|', '<wbr>').replace(/(?<!\/)\/(?=[a-z0-9])/g, '/<wbr>');
  return `<span class="${line.startsWith('- ') ? 'line item' : 'line'}">${html}</span>`;
}).join('\n');

/**
 * A line of Ruby. It breaks at its spaces and marks only: a browser would also
 * break it before a bracket.
 */
export const rubyLine = (line) =>
  line.split(' ').map((word) => word.split('|').map(together).join('<wbr>')).join(' ');
