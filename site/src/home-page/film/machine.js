// The machine without its paint: its shape with few triangles, where each of its parts and the camera are at any time, and
// the lights that fly (art/film/machine.py). The canvas draws it at the moment, and takes the colors from the pictures
// before and after it (screen.js).

const KINDS = { float32: Float32Array, uint8: Uint8Array, uint16: Uint16Array };
/** Whole numbers whose low bytes come first and then their high ones, each as the way from the one `step` before it */
function numbersOf(bytes, Kind, step) {
  const numbers = new Kind(bytes.length / Kind.BYTES_PER_ELEMENT), all = new Uint8Array(numbers.buffer), size = Kind.BYTES_PER_ELEMENT, count = numbers.length;
  for (let plane = 0; plane < size; plane++) for (let i = 0, from = plane * count; i < count; i++) all[i * size + plane] = bytes[from + i];
  for (let i = step; i < count; i++) numbers[i] += numbers[i - step];
  return numbers;
}
/**
 * What machine.py has written: the shape as { points, deltas, owners, faces }; which parts are of the `room`, the floor and the
 * walls, and not of the machine; for each of the `times` the camera, how long
 * the arm is (`stretch`) and which parts are there; and the places of each part, between which it goes straight: those of
 * the part n are from starts[n] to starts[n + 1], at the times of the numbers `whens`.
 */
export function machineOf(buffer) {
  const size = new DataView(buffer).getUint32(0, true), head = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer, 4, size))), raw = {};
  for (const [name, [at, length, kind]] of Object.entries(head.arrays)) raw[name] = new KINDS[kind](buffer, 4 + size + at, length);
  const { boxes, points: shares, deltas, owners: parts, faces: codes, tracks, ...others } = raw, owners = Uint16Array.from(numbersOf(parts, Int16Array, 1)), whole = numbersOf(shares, Uint16Array, 3), points = new Float32Array(whole.length);
  for (let i = 0; i < points.length; i++) { // A point is a share of the box of its part.
    const box = owners[Math.floor(i / 3)] * 6 + i % 3;
    points[i] = boxes[box] + whole[i] / 65535 * boxes[box + 3];
  }
  const faces = numbersOf(codes, Uint32Array, Infinity);
  for (let i = 0, high = 0; i < faces.length; i++) { // how long ago a number was new
    faces[i] = high - faces[i];
    if (faces[i] === high) high++;
  }
  const room = Array.from({ length: head.parts }, (_, part) => Math.max(...boxes.subarray(part * 6 + 3, part * 6 + 6)) > 20); // The longest part of the machine is 14 long, a key with its lead.
  return { ...head, ...others, room, aspect: head.form === 'pc' ? 2 : 0.5, owners, points, faces, deltas: numbersOf(deltas, Int16Array, 3), places: numbersOf(tracks, Int32Array, 12) };
}
/** The file is compressed, and a host may have taken that away already. */
export async function readMachine(answer) {
  const data = await answer.arrayBuffer(), [a, b] = new Uint8Array(data, 0, 2);
  if (a !== 0x1f || b !== 0x8b) return machineOf(data);
  return machineOf(await new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
}

/** The two neighbors in a list of rising numbers between which a number is, from `low` to `high` */
function around(numbers, number, low, high) {
  while (high - low > 1) {
    const middle = (low + high) >> 1;
    if (numbers[middle] <= number) low = middle;
    else high = middle;
  }
  return [low, high];
}
const shareOf = (from, to, now) => (to > from ? Math.min(1, Math.max(0, (now - from) / (to - from))) : 0);
const CAMERA = 15; // the three rows of the view, the lens and its shift
/** The camera at a time, and how long the arm is then */
export function cameraAt({ cameras, stretch, times }, time) {
  const [i, j] = around(times, time, 0, times.length - 1), k = shareOf(times[i], times[j], time), between = (numbers, size, n) => numbers[i * size + n] * (1 - k) + numbers[j * size + n] * k;
  return Float32Array.from({ length: CAMERA + 1 }, (_, n) => (n < CAMERA ? between(cameras, CAMERA, n) : between(stretch, 1, 0)));
}
export const ROWS = 10; // of the table of putParts
/**
 * Puts where the parts are at a time into a table for the canvas, which has a column of four numbers for each part. The
 * rows 0 to 2 are for the moment, 3 to 5 and 6 to 8 for two pictures (`group` 0, 1 and 2), and the last one says whether
 * the part is there in each, and whether it belongs to the machine.
 */
export function putParts({ parts, room, times, starts, whens, places, there, fine }, time, table, group) {
  const last = times.length - 1, [i, j] = around(times, time, 0, last), nearest = shareOf(times[i], times[j], time) < 0.5 ? i : j;
  for (let part = 0; part < parts; part++) {
    const own = part * times.length, isThere = there[own + nearest], at = there[own + i] === there[own + j] ? time : times[nearest]; // What comes or goes does so in its place.
    let low = starts[part], high = starts[part + 1] - 1;
    while (high - low > 1) {
      const middle = (low + high) >> 1;
      if (times[whens[middle]] <= at) low = middle;
      else high = middle;
    }
    const k = shareOf(times[whens[low]], times[whens[high]], at);
    for (let n = 0; n < 12; n++) table[((group * 3 + (n >> 2)) * parts + part) * 4 + (n & 3)] = (places[low * 12 + n] * (1 - k) + places[high * 12 + n] * k) / fine;
    table[((ROWS - 1) * parts + part) * 4 + group] = isThere;
    table[((ROWS - 1) * parts + part) * 4 + 3] = room[part] ? 0 : 1;
  }
}
/** A point as the camera sees it: right of the middle and above it in heights of the picture, and its distance */
export function seenBy(camera, [x, y, z]) {
  const row = (n) => camera[n * 4] * x + camera[n * 4 + 1] * y + camera[n * 4 + 2] * z + camera[n * 4 + 3], far = -row(2), [, , , , , , , , , , , , lens, right, up] = camera;
  return [row(0) / far * lens - right, row(1) / far * lens - up, far];
}

const GLOW = 11, NEAREST = 0.03; // the numbers of a light, and how near to the camera one of its ends may be
const ROD = 1, RING = 2; // the kinds: one in a pipe, and a ring around its start, which stands upright on the line to its end. 0 flies and has a tail.
const MIRROR = 0.5, BLUR = 0.11; // The floor is a black mirror: how much light it gives back, and how fast its images blur with the height
const PLATE = 0.26; // Above this height the light in the pipe of an outlet is behind the plate with its name.
const MARGIN = 0.03, GLOWS = 0.3; // around the picture: where a light is not seen any more, and how far its glow goes (screen.js)
export const MOST_LIGHTS = 16;
/** Where a line comes into the picture, and how much of it is there: 0 when it passes beside it */
function spanOf([ax, ay], [bx, by], aspect, margin = MARGIN) {
  let low = 0, high = 1;
  for (const [from, to, edge] of [[ax, bx, aspect / 2 + margin], [ay, by, 0.5 + margin]]) {
    if (Math.abs(to - from) < 1e-9) {
      if (Math.abs(from) > edge) return [0, 0];
      continue;
    }
    const [first, last] = [(-edge - from) / (to - from), (edge - from) / (to - from)].sort((a, b) => a - b);
    low = Math.max(low, first);
    high = Math.min(high, last);
  }
  return [low, Math.max(0, high - low)];
}
const between = (a, b, k) => a.map((one, i) => one + (b[i] - one) * k);
/**
 * The lights that are there at a time, as the canvas needs them. Each is a line from its tail to its head: { from, to:
 * [right, up, distance], radius, strength, color, kind, start, end: where it is in the room, cut: the share of it, from
 * the tail on, that is behind the camera, blur: what its radius gets at both ends, span: the part of it in the picture }.
 * The last ones, with a kind from 4 on, are the images of others in the floor.
 */
export function lightsAt({ glows, glow_at: starts, step, aspect, floor }, time, camera) {
  const n = Math.floor(time / step), k = time / step - n, read = (index) => {
    const all = new Map();
    for (let i = starts[index] ?? 0; i < (starts[index + 1] ?? 0); i++) all.set(glows[i * GLOW], glows.subarray(i * GLOW, (i + 1) * GLOW));
    return all;
  };
  const before = read(n), after = read(n + 1), lights = [], images = [], lens = camera[12];
  for (const [name, one] of before) {
    const [, kind, color, strength, ax, ay, az, bx, by, bz, radius] = between([...one], after.get(name) ?? one, k), about = { radius, strength, color, kind, lens, cut: 0, blur: [0, 0] };
    let start = [ax, ay, az];
    const end = [bx, by, bz], to = seenBy(camera, end);
    if (Math.round(kind) === RING) {
      const at = seenBy(camera, start);
      if (at[2] > NEAREST) lights.push({ ...about, from: at, to: at, start, end, span: [0, 1] });
      continue;
    }
    // Its image in the floor is that of the part above it.
    const [low, high] = [start, end].map(([, , z]) => z - floor), top = Math.round(kind) === ROD ? PLATE : Infinity;
    if (Math.max(low, high) > 0 && Math.min(low, high) < top) {
      const heights = [low, high].map((one) => Math.min(top, Math.max(0, one))), [cut, last] = heights.map((one, i) => (low === high ? i : (one - low) / (high - low))), [a, b] = [cut, last].map((share) => between(start, end, share));
      const [from, to] = [a, b].map(([x, y, z]) => seenBy(camera, [x, y, 2 * floor - z])), blur = heights.map((one) => one * one * BLUR);
      if (from[2] > NEAREST && to[2] > NEAREST && spanOf(from, to, aspect, GLOWS + 2 * (radius + Math.max(...blur)) * lens / Math.min(from[2], to[2]))[1] > 0) {
        images.push({ ...about, strength: strength * MIRROR * radius / (radius + (blur[0] + blur[1]) / 2), kind: kind + 4, cut, from, to, start: a, end: b, blur, span: [0, 1] });
      }
    }
    if (!(to[2] > NEAREST)) continue;
    let from = seenBy(camera, start), cut = 0;
    if (!(from[2] > NEAREST)) { // Its tail is behind the camera: the line ends right before it.
      cut = 1 - (to[2] - NEAREST) / (to[2] - from[2]);
      start = between(start, end, cut);
      from = seenBy(camera, start);
    }
    lights.push({ ...about, cut, from, to, start, end, span: spanOf(from, to, aspect) });
  }
  return [...lights, ...images].slice(0, MOST_LIGHTS);
}
