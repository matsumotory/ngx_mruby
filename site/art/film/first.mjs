// The ruby of the photograph in the first pictures of the film, on which the camera stands still. The film takes the place
// of the photograph there (film/player.js), and the ruby is what one looks at: the photograph has it with more light paths,
// and with the lamp above it in its upper facet. That light goes while the page has not moved yet, instead of being gone
// from one picture to the next.
import sharp from 'sharp';

/** How much of the photograph is in the pictures up to these times */
const SHARES = [[1, 1], [1.5, 0.85], [2, 0.55], [2.5, 0.25], [2.9, 0]];
const shareAt = (time) => {
  const i = SHARES.findIndex(([at]) => time <= at);
  if (i <= 0) return i ? 0 : 1;
  const [[a, from], [b, to]] = [SHARES[i - 1], SHARES[i]];
  return from + (to - from) * (time - a) / (b - a);
};
/** Where the ruby is in the photograph and in the film. Both are as high (film/photo-way.js). */
const PLACE = { phone: { photograph: [0.62, 0.37], film: [0.6188, 0.37] }, pc: { photograph: [0.70, 0.46], film: [0.70, 0.46] } };
const EDGE = 0.0587; // of the ruby, up to its gold ring, in shares of the height
const AROUND = 0.12; // the part in which both are compared

const cubic = (t) => {
  const x = Math.abs(t);
  if (x < 1) return 1.5 * x ** 3 - 2.5 * x ** 2 + 1;
  return x < 2 ? -0.5 * x ** 3 + 2.5 * x ** 2 - 4 * x + 2 : 0;
};
const readPicture = async (file) => {
  const { data, info: { width, height } } = await sharp(file).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  return { data, width, height };
};

/** Gives the first pictures of a form with the ruby of the photograph, as sharp has them. `times` and `files` are those of the film. */
export async function withRuby(form, times, files, photograph) {
  const photo = await readPicture(photograph), pictures = await Promise.all(files.slice(0, times.findIndex((time) => !shareAt(time))).map(readPicture)), [{ data: first, width, height }] = pictures;
  const [x0, y0] = [PLACE[form].film[0] * width, PLACE[form].film[1] * height], half = Math.round(AROUND * height), [left, top] = [Math.round(x0 - half), Math.round(y0 - half)];
  /** A color of the photograph at a place of the film, for a scale and a shift in pixels of the film */
  const colorAt = (x, y, c, [scale, dx, dy]) => {
    const k = height * scale / photo.height, u = PLACE[form].photograph[0] * photo.width + (x + 0.5 - x0 - dx) / k - 0.5, v = PLACE[form].photograph[1] * photo.height + (y + 0.5 - y0 - dy) / k - 0.5;
    const i = Math.floor(u), j = Math.floor(v);
    let sum = 0;
    for (let n = -1; n < 3; n++) for (let m = -1; m < 3; m++) sum += photo.data[((j + n) * photo.width + i + m) * 3 + c] * cubic(u - i - m) * cubic(v - j - n);
    return sum;
  };
  /** How like the edges of both are on the gold ring, which the light in the ruby does not change */
  const likeness = (how, step) => {
    const own = (x, y) => first[(y * width + x) * 3 + 1] + first[(y * width + x) * 3 + 2], other = (x, y) => colorAt(x, y, 1, how) + colorAt(x, y, 2, how);
    let both = 0, a = 0, b = 0;
    for (let y = top + 2; y < top + 2 * half - 2; y += step) {
      for (let x = left + 2; x < left + 2 * half - 2; x += step) {
        const far = Math.hypot(x - x0, y - y0) / half;
        if (far < 0.5 || far > 0.95) continue;
        for (const [p, q] of [[own(x + 1, y) - own(x - 1, y), other(x + 1, y) - other(x - 1, y)], [own(x, y + 1) - own(x, y - 1), other(x, y + 1) - other(x, y - 1)]]) {
          both += p * q;
          a += p * p;
          b += q * q;
        }
      }
    }
    return both / Math.sqrt(a * b);
  };
  let best = [1, 0, 0], most = -1;
  for (const [scale, shift, step] of [[0.004, 2, 5], [0.002, 1, 4], [0.001, 0.5, 4], [0.0005, 0.25, 3], [0.00025, 0.125, 3]]) {
    most = likeness(best, step);
    for (let isBetter = true; isBetter;) {
      isBetter = false;
      for (const [i, by] of [[0, scale], [0, -scale], [1, shift], [1, -shift], [2, shift], [2, -shift]]) {
        const next = best.map((one, k) => (k === i ? one + by : one)), like = likeness(next, step);
        if (like > most + 1e-6) [best, most, isBetter] = [next, like, true];
      }
    }
  }
  if (most < 0.7) throw new Error(`the photograph of ${form} does not fit: ${most.toFixed(2)}`);
  console.log(`${form}: the ruby of the photograph fits by ${most.toFixed(2)}, with a scale of ${best[0].toFixed(4)} and ${best[1].toFixed(1)}, ${best[2].toFixed(1)} px beside its place`);
  return pictures.map(({ data }, n) => {
    for (let y = top; y < top + 2 * half; y++) {
      for (let x = left; x < left + 2 * half; x++) {
        const share = shareAt(times[n]) * Math.min(1, Math.max(0, (EDGE * height - Math.hypot(x + 0.5 - x0, y + 0.5 - y0)) / (0.004 * height) + 0.5));
        for (let c = 0; share && c < 3; c++) {
          const i = (y * width + x) * 3 + c;
          data[i] = Math.max(0, Math.min(255, Math.round(data[i] + (colorAt(x, y, c, best) - data[i]) * share)));
        }
      }
    }
    return sharp(data, { raw: { width, height, channels: 3 } });
  });
}
