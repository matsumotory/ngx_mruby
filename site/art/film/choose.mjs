// Which pictures the page needs. It draws the machine between two of them, and takes the colors from both
// (src/home-page/film/screen.js). What stands behind another part in both has no color, and what shines only between them
// stays dark. The light on the large wheel stays where it is while the wheel turns, and its colors do not. So the next
// picture is the last one that leaves next to nothing without a color halfway to it, no light that comes and goes on the
// way, and no large part that has turned far. They are close where the camera goes around the machine, where a request
// arrives and where the wheel runs, and far apart where one reads. The shape of the machine and its lights are enough to know that, before any picture is made.
import { SIZE, withCanvas } from './canvas.mjs';

const MOST = 0.2;   // percent of a picture that may have no color
const FAR = 6;      // times of the list from one picture to the next: the light changes, too
const DARKER = 0.12; // of the most that a light ever has: so much may be missing between two pictures
const LARGE = 1, TURN = 0.2; // of the room: the size of a part, and how far a corner of it may go from one picture to the next
const JOIN = [16.4, 17.8]; // Here, one place becomes the next in the pictures, and not in the machine: all of them are needed.
/** The canvas of the page, which shows where both pictures have nothing, in white, and has its pixels for reading */
const askOf = (source) => {
  const asks = source.replace(/  c = painted\(c\);[\s\S]*?\* edge\(uv\);\n/, '  color = vec4(vec3(max(oa, ob) < 0.01 ? 1.0 : 0.0), 1.0);\n').replace('alpha: true, antialias: true', 'alpha: false, antialias: false, preserveDrawingBuffer: true');
  if (asks === source) throw new Error('choose.mjs does not know the shader of screen.js any more');
  return asks;
};

/**
 * Chooses from the times of the machine in `file`. `shine` has how bright everything is at each of them (machine.py).
 * `end` is the last time of the way.
 */
export async function choose(file, shine, end) {
  return withCanvas({ machine: file, change: askOf }, (page) => page.evaluate(async ([most, far, [from, to], last, shine, darker, sizes, [large, turn]]) => {
    const [{ createScreen }, { ROWS, machineOf, putParts }] = await Promise.all([import('/screen.js'), import('/machine.js')]), canvas = document.querySelector('canvas');
    const machine = machineOf(await (await fetch('/machine')).arrayBuffer()), { times, form } = machine, [width, height] = sizes[form];
    Object.assign(canvas.style, { width: `${width}px`, height: `${height}px` });
    const screen = await createScreen(canvas), gl = canvas.getContext('webgl2'), nothing = await createImageBitmap(new ImageData(2, 2)), rooms = new Map(), pixels = new Uint8Array(width * height * 4);
    screen.machine(machine);
    screen.resize();
    const roomOf = (key) => {
      if (!rooms.has(key)) screen.take(rooms.set(key, screen.room()).get(key), nothing, times[key]);
      return rooms.get(key);
    };
    /** The part of the picture halfway from `a` to `b` that is in neither of them, in percent */
    const without = (a, b) => {
      screen.show({ time: (times[a] + times[b]) / 2, a: roomOf(a), b: roomOf(b), k: 0.5, part: [1, 1, 0, 0], isLit: false });
      gl.readPixels(0, 0, width, height, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
      let count = 0;
      for (let i = 0; i < pixels.length; i += 4) count += pixels[i] > 127;
      return 100 * count / (width * height);
    };
    // A strong light is white until it is nearly gone: what one sees of it counts as well as how strong it is.
    const lights = Object.values(shine).filter((values) => Math.max(...values) > 0).flatMap((values) => [{ values, most: Math.max(...values) }, { values: values.map((value) => 1 - Math.exp(-value)), most: 1 }]);
    /** Whether a light is much brighter or darker somewhere between `a` and `b` than halfway between both */
    const misses = (a, b) => lights.some(({ values, most }) => {
      for (let i = a + 1; i < b; i++) if (Math.abs(values[i] - values[a] - (values[b] - values[a]) * (times[i] - times[a]) / (times[b] - times[a])) > darker * most) return true;
      return false;
    });
    // The corners of the large parts of the machine at each time, but for the room around it
    const { parts, points, owners } = machine, low = new Float64Array(parts * 3).fill(Infinity), high = new Float64Array(parts * 3).fill(-Infinity), table = new Float32Array(parts * ROWS * 4), known = new Map();
    points.forEach((value, i) => {
      const own = owners[Math.floor(i / 3)] * 3 + i % 3;
      low[own] = Math.min(low[own], value);
      high[own] = Math.max(high[own], value);
    });
    const some = Array.from({ length: parts }, (_, part) => part).filter((part) => { const size = Math.max(...[0, 1, 2].map((n) => high[part * 3 + n] - low[part * 3 + n])); return size > large && size < 6 * large; });
    const cornersAt = (key) => {
      if (known.has(key)) return known.get(key);
      putParts(machine, times[key], table, 0);
      const row = (part, n) => table.subarray((n * parts + part) * 4, (n * parts + part) * 4 + 4);
      const all = some.map((part) => (row(part, ROWS - 1)[0] ? Array.from({ length: 8 }, (_, corner) => {
        const at = [0, 1, 2].map((n) => ((corner >> n) & 1 ? high : low)[part * 3 + n]);
        return [0, 1, 2].map((n) => { const [a, b, c, d] = row(part, n); return a * at[0] + b * at[1] + c * at[2] + d; });
      }) : null));
      known.set(key, all);
      return all;
    };
    const turns = (a, b) => cornersAt(a).some((corners, i) => corners && cornersAt(b)[i]?.some((corner, n) => Math.hypot(...corner.map((value, m) => value - corners[n][m])) > turn));
    const chosen = [0];
    while (chosen.at(-1) < times.length - 1) {
      const here = chosen.at(-1);
      let next = here + 1;
      for (let i = here + 2; i <= Math.min(times.length - 1, here + far) && !(times[next] > from && times[next] < to) && times[next] !== last && !misses(here, i) && !turns(here, i) && without(here, i) <= most; i++) next = i;
      chosen.push(next);
      for (const [key, room] of rooms) if (key < next && rooms.delete(key)) screen.drop(room);
    }
    return chosen.map((i) => times[i]);
  }, [MOST, FAR, JOIN, end, shine, DARKER, SIZE, [LARGE, TURN]]));
}
