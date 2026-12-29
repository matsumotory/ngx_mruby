// The HTML of the words of the home pages (text.mjs): where a line may break,
// and the spaces between large letters.
import { ICONS } from './icons.mjs';

const escape = (text) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

// Large words would seem to start at different edges, because a face leaves a space before each letter. These are the
// spaces of Hiragino Sans W7, in em, and home.css takes them back.
const BEFORE = { A: 0.009, C: 0.041, M: 0.067, R: 0.067, S: 0.042, i: 0.058, m: 0.060, s: 0.040, t: 0.020, ト: 0.255, モ: 0.071, 振: 0.033, 止: 0.045, 選: 0.019, a: 0.037, n: 0.057, 送: 0.021, リ: 0.187, 次: 0.028, 許: 0.036, 呼: 0.061, 同: 0.068, T: 0.015, O: 0.041, W: 0.009, e: 0.033, g: 0.032, エ: 0.064, 権: 0.007, E: 0.067, r: 0.058 };

/** A line of the title, or of the heading of a scene. It never breaks: home.css gives it a size with which it fits. */
export function largeLine(line, kind = '') {
  if (!(line[0] in BEFORE)) throw new Error(`typeset.mjs does not know the space before ${line[0]} (${line})`);
  return `<span class="phrase${kind && ` ${kind}`}" style="--set-in: ${BEFORE[line[0]]}">${escape(line)}</span>`;
}

/**
 * The text of an ask (asks.mjs): what the reader wants, the page to read, and
 * the rules. The page stands there by its path, after a sign for a document,
 * and each rule after a dot. What the eye does not need, the start of the
 * address and the hyphens, is in the text all the same, and is copied with it.
 * The end of a line is in its element: between two of them, a text that one can
 * change would show it as an empty line.
 */
const unseen = (words) => `<span class="unseen">${words}</span>`;
export const askLines = (lines) => lines.map((line, i) => askLine(line, i, i < lines.length - 1 ? '\n' : '')).join('');
function askLine(line, i, end) {
  const html = escape(line).replaceAll('|', '<wbr>');
  if (i === 0) return `<span class="line want">${html}${end}</span>`;
  const [, start, path] = /^([^:]+: https?:\/\/[^/]+\/(?:markdown\/)?)(\S+)$/.exec(html) ?? [];
  if (path) return `<span class="line page">${ICONS.page}${unseen(start.slice(0, start.indexOf('http')))}<a href="${start.slice(start.indexOf('http'))}${path}" contenteditable="false">${unseen(start.slice(start.indexOf('http')))}${path.replaceAll('/', '/<wbr>')}</a>${end}</span>`;
  if (line.startsWith('- ')) return `<span class="line rule">${unseen('- ')}${html.slice(2)}${end}</span>`;
  return `<span class="line goal">${html}${end}</span>`;
}
