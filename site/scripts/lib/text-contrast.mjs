// The contrast of words with a picture behind them (WCAG 2.2, 1.4.3), read
// from the pixels: contrast.py knows the colors of the tokens only. A program
// reads the lines of words with `linesOf`, hides the words, takes a screenshot
// and gives both to `contrasts`.
import sharp from 'sharp';

const GLINT = 0.01; // the share of the pixels behind a line that does not count
const luminance = (rgb) => rgb.map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);

/**
 * Runs in the page: every line of words in `parts` that is in the window, with
 * its box, its color and how far it is shown. A line that is shown less than
 * `least` comes or goes, and is not read.
 */
export function linesOf({ parts, least = 0.6 }) {
  const found = [], opacity = (e) => (e ? Number(getComputedStyle(e).opacity) * opacity(e.parentElement) : 1);
  const add = (text, element, style, boxes) => {
    const shown = opacity(element);
    if (shown < least) return;
    for (const { left, top, width, height } of boxes) if (width > 1 && top < innerHeight && top + height > 0) found.push({ text: text.trim(), shown, color: style.color, size: parseFloat(style.fontSize), left, top, width, height });
  };
  const isRead = (element) => element.closest(parts) && !element.closest('.sr-only, [data-paint], noscript') && element.checkVisibility();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const element = node.parentElement, range = document.createRange();
    if (!node.data.trim() || !isRead(element)) continue;
    range.selectNodeContents(node);
    add(node.data, element, getComputedStyle(element), range.getClientRects());
  }
  for (const field of document.querySelectorAll('input[placeholder]')) {
    if (!isRead(field) || field.value) continue;
    const { left, top, width, height } = field.getBoundingClientRect(), { paddingLeft, paddingRight, fontSize } = getComputedStyle(field), high = parseFloat(fontSize);
    add(field.placeholder, field, getComputedStyle(field, '::placeholder'), [{ left: left + parseFloat(paddingLeft), top: top + (height - high) / 2, width: width - parseFloat(paddingLeft) - parseFloat(paddingRight), height: high }]);
  }
  return found;
}

/** The contrast of each line with the brightest or the darkest part behind it, whichever is less. `png` shows the window without the words, `ratio` pixels for one of CSS. */
export async function contrasts(png, lines, ratio = 1) {
  const { data, info } = await sharp(png).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  return lines.flatMap(({ text, shown, color, size, left, top, width, height }) => {
    const behind = [];
    for (let y = Math.max(0, Math.floor(top * ratio)); y < Math.min(info.height, (top + height) * ratio); y++) {
      for (let x = Math.max(0, Math.floor(left * ratio)); x < Math.min(info.width, (left + width) * ratio); x++) behind.push([...data.subarray((y * info.width + x) * 3, (y * info.width + x) * 3 + 3)]);
    }
    if (!behind.length) return [];
    const own = color.match(/[\d.]+/g).slice(0, 3).map(Number), sorted = behind.map((rgb) => [luminance(rgb), rgb]).sort(([a], [b]) => a - b);
    const least = [GLINT, 1 - GLINT].map((share) => {
      const [light, rgb] = sorted[Math.floor(share * (sorted.length - 1))], word = luminance(own.map((v, i) => v * shown + rgb[i] * (1 - shown)));
      return (Math.max(word, light) + 0.05) / (Math.min(word, light) + 0.05);
    });
    return [{ text, size, contrast: Math.min(...least) }];
  });
}
