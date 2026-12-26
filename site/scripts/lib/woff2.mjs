// What a WOFF2 file says of itself: the characters that it has a glyph for
// and how wide they are, and its names. It reads the table directory of WOFF2
// (W3C, "WOFF File Format 2.0", section 4) and the OpenType tables cmap,
// head, hhea, hmtx and name, with the Brotli of Node.js and without a font
// library.
import { brotliDecompressSync } from 'node:zlib';

// The numbers of the tables that matter here, in the list of known tags of
// the format, and the number that says that the tag itself follows
const CMAP = 0;
const HEAD = 1;
const HHEA = 2;
const HMTX = 3;
const NAME = 5;
const GLYF = 10;
const LOCA = 11;
const OTHER_TAG = 63;

/**
 * The characters (code points, in order) and the names by number of a face,
 * and `widths`, how far each character moves the pen, in em (without kerning).
 */
export function readWoff2(file) {
  if (file.toString('latin1', 0, 4) !== 'wOF2' || file.toString('latin1', 4, 8) === 'ttcf') throw new Error('not a WOFF2 file of one face');
  let at = 48; // after the header
  const number = () => { // UIntBase128
    let value = 0;
    for (;;) {
      const byte = file[at++];
      value = value * 128 + (byte & 127);
      if (byte < 128) return value;
    }
  };
  const tables = new Map();
  const changed = new Set();
  let end = 0;
  for (let left = file.readUInt16BE(12); left > 0; left--) {
    const flags = file[at++];
    const tag = flags & 63;
    if (tag === OTHER_TAG) at += 4;
    let length = number();
    // glyf and loca are changed unless the flags say 3, the others when the
    // flags say something. A changed table is as long as the next number.
    if (tag === GLYF || tag === LOCA ? flags >> 6 !== 3 : flags >> 6 !== 0) {
      length = number();
      changed.add(tag);
    }
    if (tag !== OTHER_TAG) tables.set(tag, [end, end + length]);
    end += length;
  }
  const data = brotliDecompressSync(file.subarray(at, at + file.readUInt32BE(20)));
  if (data.length !== end) throw new Error(`the tables have ${data.length} bytes, the directory says ${end}`);
  if (changed.has(HMTX)) throw new Error('the widths are in a form that this does not read');
  const [cmap, head, hhea, hmtx, name] = [CMAP, HEAD, HHEA, HMTX, NAME].map((tag) => data.subarray(...tables.get(tag)));
  const glyphs = glyphsOf(cmap);
  // The last width is that of all glyphs that follow.
  const [em, last] = [head.readUInt16BE(18), hhea.readUInt16BE(34) - 1];
  const widths = new Map([...glyphs].map(([c, glyph]) => [c, hmtx.readUInt16BE(4 * Math.min(glyph, last)) / em]));
  return { characters: [...glyphs.keys()].sort((a, b) => a - b), names: namesOf(name), widths };
}

/** The number of the glyph of each character */
function glyphsOf(cmap) {
  const found = new Map();
  let read = 0;
  for (let i = 0; i < cmap.readUInt16BE(2); i++) {
    // The tables of Unicode: platform 0, and 3 with the encodings 1 and 10
    const [platform, encoding] = [cmap.readUInt16BE(4 + 8 * i), cmap.readUInt16BE(6 + 8 * i)];
    if (platform !== 0 && !(platform === 3 && (encoding === 1 || encoding === 10))) continue;
    const table = cmap.subarray(cmap.readUInt32BE(8 + 8 * i));
    const format = table.readUInt16BE(0);
    if (format === 4) {
      const size = table.readUInt16BE(6); // twice the number of segments
      for (let s = 0; s < size; s += 2) {
        const [last, first, delta] = [table.readUInt16BE(14 + s), table.readUInt16BE(16 + size + s), table.readUInt16BE(16 + 2 * size + s)];
        const place = 16 + 3 * size + s;
        const offset = table.readUInt16BE(place);
        for (let c = first; c <= last && c < 0xffff; c++) {
          const listed = offset ? table.readUInt16BE(place + offset + 2 * (c - first)) : c;
          const glyph = listed && (listed + delta) % 0x10000;
          if (glyph) found.set(c, glyph);
        }
      }
      read++;
    } else if (format === 12) {
      for (let g = 0; g < table.readUInt32BE(12); g++) {
        const [first, last, glyph] = [16, 20, 24].map((field) => table.readUInt32BE(field + 12 * g));
        for (let c = first; c <= last; c++) found.set(c, glyph + c - first);
      }
      read++;
    }
  }
  if (!read) throw new Error('no table of characters in a format that this reads');
  return found;
}

function namesOf(name) {
  const found = {};
  const strings = name.readUInt16BE(4);
  for (let i = 0; i < name.readUInt16BE(2); i++) {
    const [platform, , , id, length, offset] = Array.from({ length: 6 }, (_, k) => name.readUInt16BE(6 + 12 * i + 2 * k));
    const bytes = Buffer.from(name.subarray(strings + offset, strings + offset + length));
    (found[id] ??= []).push(platform === 1 ? bytes.toString('latin1') : bytes.swap16().toString('utf16le'));
  }
  return found;
}
