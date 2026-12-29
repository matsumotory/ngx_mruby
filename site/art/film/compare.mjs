// How far what the page draws is from a picture of the same moment. It draws the machine at times of which the page has no
// picture, as the page does, and lays that beside one that Blender has made for the time, with the lights that fly.
import sharp from 'sharp';
import { SIZE, withCanvas } from './canvas.mjs';

const BLOCK = 24; // px: a difference counts for a part of the picture of this size
const SHOWN = 10, TILE = 240; // the worst places that one gets to see, and their size

/**
 * `times` are those to look at, and `keys` those of the pictures. `pictureOf` gives the file of a picture, and `realOf` that
 * of the one to compare with. `out` gets the worst places, with what the page draws above and the picture below.
 */
export async function compare(form, { machine, times, keys, pictureOf, realOf, out }) {
  const [width, height] = SIZE[form], change = (source) => source.replace('alpha: true, antialias: true', 'alpha: true, antialias: true, preserveDrawingBuffer: true');
  const drawn = await withCanvas({ machine, pictureOf, change }, (page) => page.evaluate(async ([times, keys, wide, high]) => {
    const [{ createScreen }, { machineOf }] = await Promise.all([import('/screen.js'), import('/machine.js')]), canvas = document.querySelector('canvas'), rooms = new Map();
    Object.assign(canvas.style, { width: `${wide}px`, height: `${high}px` });
    const screen = await createScreen(canvas);
    screen.machine(machineOf(await (await fetch('/machine')).arrayBuffer()));
    screen.resize();
    const roomOf = async (time) => {
      if (!rooms.has(time)) screen.take(rooms.set(time, screen.room()).get(time), await createImageBitmap(await (await fetch(`/picture/${time}`)).blob(), { colorSpaceConversion: 'none' }), time);
      return rooms.get(time);
    };
    const all = [];
    for (const time of times) {
      const i = keys.findLastIndex((key) => key <= time), a = await roomOf(keys[i]), b = await roomOf(keys[i + 1]);
      screen.show({ time, a, b, k: (time - keys[i]) / (keys[i + 1] - keys[i]), part: [1, 1, 0, 0] });
      all.push(canvas.toDataURL('image/png').slice(22));
      for (const [key, room] of rooms) if (key < keys[i] && rooms.delete(key)) screen.drop(room);
    }
    return all;
  }, [times, keys, width, height]));
  const looks = await Promise.all(times.map(async (time, n) => {
    const own = await sharp(Buffer.from(drawn[n], 'base64')).removeAlpha().raw().toBuffer(), real = await sharp(realOf(time)).removeAlpha().resize(width, height).raw().toBuffer(), across = Math.ceil(width / BLOCK), blocks = new Float64Array(across * Math.ceil(height / BLOCK));
    let sum = 0;
    for (let i = 0; i < own.length; i++) {
      const far = Math.abs(own[i] - real[i]), pixel = Math.floor(i / 3), x = pixel % width, y = Math.floor(pixel / width);
      sum += far;
      blocks[Math.floor(y / BLOCK) * across + Math.floor(x / BLOCK)] += far / (3 * BLOCK * BLOCK);
    }
    const most = Math.max(...blocks), at = blocks.indexOf(most);
    return { time, own, real, mean: sum / own.length, most, x: (at % across) * BLOCK, y: Math.floor(at / across) * BLOCK };
  }));
  const means = looks.map(({ mean }) => mean).sort((a, b) => a - b), worst = looks.toSorted((a, b) => b.most - a.most).slice(0, SHOWN);
  const raw = { raw: { width, height, channels: 3 } }, place = (at, size) => Math.max(0, Math.min(size - TILE, at + (BLOCK - TILE) / 2));
  const tiles = await Promise.all(worst.flatMap(({ own, real, x, y }, column) => [own, real].map(async (picture, row) => ({
    input: await sharp(picture, raw).extract({ left: place(x, width), top: place(y, height), width: TILE, height: TILE }).png().toBuffer(), left: column * (TILE + 4), top: row * (TILE + 4),
  }))));
  await sharp({ create: { width: worst.length * (TILE + 4), height: 2 * (TILE + 4), channels: 3, background: '#888' } }).composite(tiles).jpeg({ quality: 88 }).toFile(out);
  console.log(`${form}: ${times.length} times; the mean difference is ${means[means.length >> 1].toFixed(1)} of 255 in the middle, and ${means.at(-1).toFixed(1)} at most`);
  console.log(`the places that differ most: ${worst.map(({ time, most }) => `${most.toFixed(0)} at ${time}`).join(', ')}; ${out}`);
}
