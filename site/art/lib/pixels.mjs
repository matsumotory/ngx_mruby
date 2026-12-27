// Pictures as lists of numbers: red, green and blue of each pixel in turn, line by line from above, from 0 to 1.

/**
 * A smaller picture (Lanczos with three lobes). It works on floats, so that a render with more pixels than its
 * picture gives soft edges also to thin lines of light.
 */
export function shrink(picture, [width, height], [toWidth, toHeight]) {
  const lanczos = (x) => {
    if (Math.abs(x) < 1e-6) return 1;
    if (Math.abs(x) >= 3) return 0;
    const angle = Math.PI * Math.abs(x);
    return 3 * Math.sin(angle) * Math.sin(angle / 3) / (angle * angle);
  };
  // For each new pixel, the old ones that it consists of, and how much of each
  const sources = (from, to) => Array.from({ length: to }, (_, i) => {
    const ratio = from / to, middle = (i + 0.5) * ratio - 0.5, places = [], shares = [];
    let sum = 0;
    for (let j = Math.ceil(middle - 3 * ratio); j <= Math.floor(middle + 3 * ratio); j++) {
      const share = lanczos((j - middle) / ratio);
      places.push(Math.min(from - 1, Math.max(0, j)));
      shares.push(share);
      sum += share;
    }
    return { places, shares: shares.map((share) => share / sum) };
  });
  const narrow = new Float32Array(toWidth * height * 3), small = new Float32Array(toWidth * toHeight * 3);
  const columns = sources(width, toWidth), rows = sources(height, toHeight), line = toWidth * 3;
  for (let y = 0; y < height; y++) {
    columns.forEach(({ places, shares }, x) => {
      for (let channel = 0; channel < 3; channel++) {
        let sum = 0;
        for (let j = 0; j < places.length; j++) sum += picture[(y * width + places[j]) * 3 + channel] * shares[j];
        narrow[y * line + x * 3 + channel] = sum;
      }
    });
  }
  rows.forEach(({ places, shares }, y) => {
    for (let x = 0; x < line; x++) {
      let sum = 0;
      for (let j = 0; j < places.length; j++) sum += narrow[places[j] * line + x] * shares[j];
      small[y * line + x] = sum;
    }
  });
  return small;
}

/**
 * Adds a very fine gray grain, `amount` strong, which hides the steps in dark gradients. The random numbers
 * (mulberry32) are the same each time.
 */
export function grain(picture, amount) {
  let seed = 7;
  const random = () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  for (let i = 0; i < picture.length; i += 3) {
    const gray = (random() + random() - 1) * 0.8 * amount;
    for (let channel = 0; channel < 3; channel++) picture[i + channel] += gray;
  }
  return picture;
}

const whole = (picture, List, most) => {
  const numbers = new List(picture.length);
  for (let i = 0; i < numbers.length; i++) numbers[i] = Math.min(most, Math.max(0, Math.round(picture[i] * most)));
  return numbers;
};
/** Whole numbers, from 0 to 255 and from 0 to 65535 */
export const toBytes = (picture) => whole(picture, Uint8Array, 255);
export const toWords = (picture) => whole(picture, Uint16Array, 65535);
