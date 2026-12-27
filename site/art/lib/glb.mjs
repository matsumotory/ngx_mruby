// Writes a glTF 2.0 file in its binary form: one JSON text, and all numbers behind it in one block.
import fs from 'node:fs';

const SIZES = { SCALAR: 1, VEC2: 2, VEC3: 3 };
// The numbers of the format for its kinds of data
const FLOAT = 5126, UNSIGNED_INT = 5125, VERTICES = 34962, INDICES = 34963;
const MAGIC = 0x46546c67, JSON_BLOCK = 0x4e4f534a, BINARY_BLOCK = 0x004e4942;

const integers = (...values) => Buffer.from(Uint32Array.from(values).buffer);
const padded = (bytes, filler) => Buffer.concat([bytes, Buffer.alloc((4 - bytes.length % 4) % 4, filler)]);

export class Glb {
  constructor(generator) {
    this.json = {
      asset: { version: '2.0', generator }, scene: 0, scenes: [{ nodes: [] }],
      nodes: [], meshes: [], materials: [], accessors: [], bufferViews: [], buffers: [{ byteLength: 0 }],
    };
    this.blocks = [];
    this.length = 0;
  }
  /** Adds something to one of the lists of the JSON, and gives its number there. */
  add(list, item) { return this.json[list].push(item) - 1; }
  /** The numbers of vertices, or of triangles if `isIndex`. Gives the number of the accessor. */
  numbers(array, type, isIndex = false) {
    const size = SIZES[type], accessor = {
      bufferView: this.json.bufferViews.length, componentType: isIndex ? UNSIGNED_INT : FLOAT,
      count: array.length / size, type,
    };
    if (!isIndex) {
      accessor.min = Array(size).fill(Infinity);
      accessor.max = Array(size).fill(-Infinity);
      array.forEach((x, i) => {
        accessor.min[i % size] = Math.min(accessor.min[i % size], x);
        accessor.max[i % size] = Math.max(accessor.max[i % size], x);
      });
    }
    this.add('bufferViews', {
      buffer: 0, byteOffset: this.length, byteLength: array.byteLength, target: isIndex ? INDICES : VERTICES,
    });
    const block = padded(Buffer.from(array.buffer, array.byteOffset, array.byteLength), 0);
    this.blocks.push(block);
    this.length += block.length;
    return this.add('accessors', accessor);
  }
  /** Adds a node to the scene. */
  node(node) { this.json.scenes[0].nodes.push(this.add('nodes', node)); }
  write(file) {
    this.json.buffers[0].byteLength = this.length;
    const text = padded(Buffer.from(JSON.stringify(this.json)), ' ');
    fs.writeFileSync(file, Buffer.concat([
      integers(MAGIC, 2, 28 + text.length + this.length, text.length, JSON_BLOCK), text,
      integers(this.length, BINARY_BLOCK), ...this.blocks,
    ]));
  }
}
