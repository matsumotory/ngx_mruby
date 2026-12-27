// Takes an MP4 file apart for the page (src/home-page/film/reel.js).
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** What H.265 needs to know before the first picture, without the notes of the program that made it (SEI, types 39 and 40) */
function withoutNotes(config) {
  const kept = [];
  let at = 23;
  for (let left = config[22]; left > 0; left--) {
    const start = at, type = config[at] & 63;
    let units = config.readUInt16BE(at + 1);
    for (at += 3; units > 0; units--) at += 2 + config.readUInt16BE(at);
    if (type !== 39 && type !== 40) kept.push(config.subarray(start, at));
  }
  return Buffer.concat([config.subarray(0, 22), Buffer.from([kept.length]), ...kept]);
}

/**
 * Writes the pictures of `film` into the folder `out`. Each run of pictures from one whole picture to the next becomes
 * a file, NAME-00.bin and so on. Gives what the index says of them: the codec, the size of the pictures, `sizes`, the
 * bytes of each, and `runs`, the first picture of each run.
 */
export function pack(film, out, name) {
  const data = readFileSync(film);
  const u8 = (at) => data[at], u16 = (at) => data.readUInt16BE(at), u32 = (at) => data.readUInt32BE(at);

  /** The boxes between two places: [type, start of its content, end] */
  function* boxes(from, to) {
    for (let at = from; at < to;) {
      let size = u32(at), head = 8;
      if (size === 1) [size, head] = [Number(data.readBigUInt64BE(at + 8)), 16];
      if (size === 0) size = to - at;
      yield [data.toString('latin1', at + 4, at + 8), at + head, at + size];
      at += size;
    }
  }
  function find(path, from = 0, to = data.length) {
    const [first, ...rest] = path;
    for (const [type, a, b] of boxes(from, to)) if (type === first) return rest.length ? find(rest, a, b) : [a, b];
    throw new Error(`no ${first}`);
  }
  const table = find(['moov', 'trak', 'mdia', 'minf', 'stbl']);
  const inTable = (type) => find([type], ...table);

  // What the browser needs to know of the codec
  const [stsd] = inTable('stsd'), [entry, start, end] = [...boxes(stsd + 8, stsd + 8 + u32(stsd + 8))][0];
  const width = u16(start + 24), height = u16(start + 26), config = {};
  for (const [type, a, b] of boxes(start + 78, end)) config[type] = data.subarray(a, b);
  const hex = (n, digits = 2) => n.toString(16).padStart(digits, '0');
  let codec, description;
  if (config.av1C) {
    const c = config.av1C, profile = c[1] >> 5, level = c[1] & 31, tier = c[2] >> 7, high = (c[2] >> 6) & 1;
    codec = `av01.${profile}.${String(level).padStart(2, '0')}${tier ? 'H' : 'M'}.${high ? '10' : '08'}`;
  } else if (config.avcC) {
    const c = config.avcC;
    codec = `avc1.${hex(c[1])}${hex(c[2])}${hex(c[3])}`;
    description = c.toString('base64');
  } else if (config.hvcC) {
    const c = config.hvcC, profile = c[1] & 31, flags = c.readUInt32BE(2);
    let turned = 0;
    for (let i = 0; i < 32; i++) if (flags & (1 << i)) turned |= 1 << (31 - i);
    const rest = [...c.subarray(6, 12)];
    while (rest.length && !rest.at(-1)) rest.pop();
    codec = ['hvc1', `${['', 'A', 'B', 'C'][c[1] >> 6]}${profile}`, (turned >>> 0).toString(16), `${c[1] & 32 ? 'H' : 'L'}${c[12]}`, ...rest.map((n) => n.toString(16))].join('.');
    description = withoutNotes(c).toString('base64');
  } else throw new Error(`unknown codec ${entry}`);

  // Where each picture is
  const [stsz] = inTable('stsz'), same = u32(stsz + 4), count = u32(stsz + 8);
  const sizes = Array.from({ length: count }, (_, i) => same || u32(stsz + 12 + 4 * i));
  let offsets;
  try {
    const [at] = inTable('stco');
    offsets = Array.from({ length: u32(at + 4) }, (_, i) => u32(at + 8 + 4 * i));
  } catch {
    const [at] = inTable('co64');
    offsets = Array.from({ length: u32(at + 4) }, (_, i) => Number(data.readBigUInt64BE(at + 8 + 8 * i)));
  }
  const [stsc] = inTable('stsc'), groups = Array.from({ length: u32(stsc + 4) }, (_, i) => [u32(stsc + 8 + 12 * i), u32(stsc + 12 + 12 * i)]);
  const places = [];
  offsets.forEach((offset, chunk) => {
    const each = groups.findLast(([first]) => first <= chunk + 1)[1];
    for (let i = 0; i < each && places.length < count; i++) {
      places.push(offset);
      offset += sizes[places.length - 1];
    }
  });
  const [stss] = inTable('stss'), whole = Array.from({ length: u32(stss + 4) }, (_, i) => u32(stss + 8 + 4 * i) - 1);
  try {
    const [ctts, stop] = inTable('ctts');
    for (let i = 0; i < u32(ctts + 4); i++) if (u32(ctts + 12 + 8 * i) !== u32(ctts + 12)) throw new Error('the pictures are not in the order in which they are shown');
    void stop;
  } catch (error) {
    if (!/^no ctts/.test(error.message)) throw error;
  }

  mkdirSync(out, { recursive: true });
  whole.forEach((first, n) => {
    const own = sizes.slice(first, whole[n + 1] ?? count);
    const bytes = Buffer.concat(own.map((size, i) => data.subarray(places[first + i], places[first + i] + size)));
    writeFileSync(join(out, `${name}-${String(n).padStart(2, '0')}.bin`), bytes);
  });
  return { codec, ...(description ? { description } : {}), width, height, sizes, runs: whole };
}
