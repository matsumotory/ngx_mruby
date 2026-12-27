// The contrast of words with a picture behind them (WCAG 2.2, 1.4.3), read
// from the pixels: contrast.py knows the colors of the tokens only. A program
// reads the lines of words with `linesOf`, hides the words, takes a screenshot
// and gives both to `contrasts`.
import sharp from 'sharp';

const GLINT = 0.01; // the share of the pixels behind a line that does not count
/** A computed color as red, green and blue up to 255, and how much of it is there */
function parse(color) {
  const [r, g, b, alpha = 1] = color.replace('srgb', '').match(/[\d.]+(?:e-?\d+)?/g).map(Number);
  return { rgb: [r, g, b].map((v) => (color.startsWith('color(') ? v * 255 : v)), alpha };
}
const luminance = (rgb) => rgb.map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);

/**
 * Runs in the page: every line of words in `parts`, also outside the window,
 * with its box, its color and how far it is shown. A line that is shown less
 * than `least` comes or goes, and is not read. `withHidden` reads the hidden
 * lines, too: those that take the place of another one when they are chosen.
 */
export function linesOf({ parts, least = 0.6, withHidden = false }) {
  const found = [], opacity = (e) => (e ? Number(getComputedStyle(e).opacity) * opacity(e.parentElement) : 1);
  const add = (text, element, style, boxes) => {
    const shown = opacity(element);
    if (shown < least) return;
    for (const { left, top, width, height } of boxes) if (width > 1) found.push({ text: text.trim(), shown, color: style.color, size: parseFloat(style.fontSize), left, top, width, height });
  };
  const isRead = (element) => element.closest(parts) && !element.closest('.sr-only, .unseen, [data-paint], noscript') && element.checkVisibility({ visibilityProperty: !withHidden });
  // The name beside the logo is not seen where it has no room and goes to a second line (home.css).
  const isCutOff = ({ top }, element) => { const box = element.closest('.site-title')?.getBoundingClientRect(); return box && top >= box.bottom; };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const element = node.parentElement, range = document.createRange();
    if (!node.data.trim() || !isRead(element)) continue;
    range.selectNodeContents(node);
    add(node.data, element, getComputedStyle(element), [...range.getClientRects()].filter((box) => !isCutOff(box, element)));
  }
  for (const field of document.querySelectorAll('input[placeholder]')) {
    if (!isRead(field) || field.value) continue;
    // Its letters have no box of their own: they are as wide as in a line, and stand in the middle or at the start.
    const { left, top, width, height } = field.getBoundingClientRect(), { font, letterSpacing, paddingLeft, fontSize, textAlign } = getComputedStyle(field), high = parseFloat(fontSize);
    const letters = document.body.appendChild(document.createElement('span'));
    letters.textContent = field.placeholder;
    letters.style.cssText = `position: absolute; white-space: pre; font: ${font}; letter-spacing: ${letterSpacing}`;
    const wide = Math.min(width, letters.getBoundingClientRect().width);
    letters.remove();
    add(field.placeholder, field, getComputedStyle(field, '::placeholder'), [{ left: left + (textAlign === 'center' ? (width - wide) / 2 : parseFloat(paddingLeft)), top: top + (height - high) / 2, width: wide, height: high }]);
  }
  return found;
}

/** The contrast of each line in the window with the brightest or the darkest part behind it, whichever is less. `png` shows the window without the words, `ratio` pixels for one of CSS. */
export async function contrasts(png, lines, ratio = 1) {
  const { data, info } = await sharp(png).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  return lines.flatMap(({ text, shown, color, size, left, top, width, height }) => {
    const behind = [];
    for (let y = Math.max(0, Math.floor(top * ratio)); y < Math.min(info.height, (top + height) * ratio); y++) {
      for (let x = Math.max(0, Math.floor(left * ratio)); x < Math.min(info.width, (left + width) * ratio); x++) behind.push([...data.subarray((y * info.width + x) * 3, (y * info.width + x) * 3 + 3)]);
    }
    if (!behind.length) return [];
    const { rgb: own, alpha } = parse(color), there = shown * alpha, sorted = behind.map((rgb) => [luminance(rgb), rgb]).sort(([a], [b]) => a - b);
    const least = [GLINT, 1 - GLINT].map((share) => {
      const [light, rgb] = sorted[Math.floor(share * (sorted.length - 1))], word = luminance(own.map((v, i) => v * there + rgb[i] * (1 - there)));
      return (Math.max(word, light) + 0.05) / (Math.min(word, light) + 0.05);
    });
    return [{ text, size, contrast: Math.min(...least) }];
  });
}
