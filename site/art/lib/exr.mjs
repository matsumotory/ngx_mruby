// Reads the OpenEXR files that Blender writes: one part for each layer, in lines and with ZIP compression, whose
// numbers are 16-bit or 32-bit floats. Another kind of file makes it throw.
import fs from 'node:fs';
import zlib from 'node:zlib';

const MAGIC = 20000630, VERSION = 2, IS_MULTIPART = 0x1000;
const HALF = 1, FLOAT = 2, BYTES = { [HALF]: 2, [FLOAT]: 4 };
const ZIP = 3, LINES = 16; // the lines of a chunk

/** The value of each 16-bit float */
const HALVES = Float32Array.from({ length: 1 << 16 }, (_, bits) => {
  const sign = bits & 0x8000 ? -1 : 1, exponent = (bits >> 10) & 31, fraction = bits & 1023;
  if (exponent === 0) return sign * fraction * 2 ** -24;
  if (exponent === 31) return fraction ? NaN : sign * Infinity;
  return sign * (1 + fraction / 1024) * 2 ** (exponent - 15);
});

/** The bytes of a chunk. They are stored as differences, all bytes at even places before those at odd ones. */
function unpack(packed, length) {
  if (packed.length === length) return packed; // It was not compressed, because that would have made it longer.
  const bytes = zlib.inflateSync(packed), out = Buffer.allocUnsafe(length), half = (length + 1) >> 1;
  for (let i = 1; i < length; i++) bytes[i] += bytes[i - 1] - 128;
  for (let i = 0; i < length; i++) out[i] = bytes[(i >> 1) + (i & 1 ? half : 0)];
  return out;
}

/**
 * Opens a file: { width, height, read }. read(name) gives the numbers of a layer by the names of its channels, such
 * as { R, G, B }, line by line from above.
 */
export function openExr(file) {
  const data = fs.readFileSync(file);
  if (data.readInt32LE(0) !== MAGIC || data.readInt32LE(4) !== (VERSION | IS_MULTIPART)) {
    throw new Error(`${file} is not an OpenEXR file with parts`);
  }
  let at = 8;
  const text = () => {
    const end = data.indexOf(0, at), value = data.toString('latin1', at, end);
    at = end + 1;
    return value;
  };
  // A part has a list of attributes, and an empty name ends the list, also that of the parts.
  const parts = new Map();
  while (data[at]) {
    const part = {};
    while (data[at]) {
      const name = text();
      text(); // its type
      const length = data.readInt32LE(at);
      part[name] = data.subarray(at + 4, at + 4 + length);
      at += 4 + length;
    }
    at++;
    if (part.compression[0] !== ZIP) throw new Error(`${file}: only ZIP compression can be read`);
    parts.set(part.name.toString('latin1'), part);
  }
  at++;
  for (const part of parts.values()) {
    part.chunks = Array.from({ length: part.chunkCount.readInt32LE(0) }, () => {
      const place = Number(data.readBigUInt64LE(at));
      at += 8;
      return place + 4; // after the number of the part
    });
  }
  const [{ dataWindow }] = parts.values();
  const width = dataWindow.readInt32LE(8) + 1, height = dataWindow.readInt32LE(12) + 1;

  function read(name) {
    const { channels: list, chunks } = parts.get(name), channels = [];
    let lineLength = 0;
    for (let i = 0; list[i];) {
      const end = list.indexOf(0, i), type = list.readInt32LE(end + 1), numbers = new Float32Array(width * height);
      if (!BYTES[type]) throw new Error(`${file}: the channel ${name} has no floats`);
      channels.push({ name: list.toString('latin1', i, end).split('.').pop(), type, offset: lineLength, numbers });
      lineLength += BYTES[type] * width;
      i = end + 17; // the type, and three numbers that are not needed
    }
    for (const chunk of chunks) {
      const first = data.readInt32LE(chunk), length = data.readInt32LE(chunk + 4);
      const lines = Math.min(LINES, height - first);
      const bytes = unpack(data.subarray(chunk + 8, chunk + 8 + length), lines * lineLength);
      for (const { type, offset, numbers } of channels) {
        for (let line = 0; line < lines; line++) {
          const start = line * lineLength + offset, to = (first + line) * width;
          if (type === FLOAT) {
            for (let x = 0; x < width; x++) numbers[to + x] = bytes.readFloatLE(start + 4 * x);
          } else {
            for (let x = 0; x < width; x++) {
              numbers[to + x] = HALVES[bytes[start + 2 * x] | bytes[start + 2 * x + 1] << 8];
            }
          }
        }
      }
    }
    return Object.fromEntries(channels.map((channel) => [channel.name, channel.numbers]));
  }
  return { width, height, read };
}
