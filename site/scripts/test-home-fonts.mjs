// The face of src/home-page/fonts/ in its two weights, for the pages and once
// more for the first screen, which make.sh there makes: each file has the
// characters of its text and no others, says whose it is and under which
// license, and does not carry the name that its license reserves. A change of a
// text fails here until make.sh has run. check-home.mjs sees that the texts have
// the characters of the pages.
//
//   node scripts/test-home-fonts.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { readWoff2 } from './lib/woff2.mjs';

const folder = new URL('../src/home-page/fonts/', import.meta.url);
const read = (name) => fs.readFileSync(new URL(name, folder), 'utf8');
const lettersOf = (text) => [...new Set(read(text).replaceAll('\n', ''))].map((c) => c.codePointAt(0));
const show = (list) => list.map((c) => `${String.fromCodePoint(c)} (U+${c.toString(16).toUpperCase().padStart(4, '0')})`).join(', ') || 'none';

const FAMILY = 'ngx Sans', LICENSE = 'OFL-noto-sans-jp.txt', WEIGHTS = { 500: 'Medium', 700: 'Bold' };
const FACES = { 'ngx-sans-500': 'chars.txt', 'ngx-sans-700': 'chars.txt', 'ngx-sans-first-500': 'first-500.txt', 'ngx-sans-first-700': 'first-700.txt' };
const files = fs.readdirSync(folder);
assert.deepEqual(files.filter((f) => f.endsWith('.woff2')).sort(), Object.keys(FACES).map((face) => `${face}.woff2`).sort(), 'the faces of the folder');
assert.deepEqual(files.filter((f) => f.startsWith('OFL-')), [LICENSE], 'the license of the folder');
assert.match(read(LICENSE), /^SIL OPEN FONT LICENSE Version 1\.1 - 26 February 2007$/m, `${LICENSE}: the text of the license`);

let bytes = 0;
for (const [own, text] of Object.entries(FACES)) {
  const weight = own.split('-').at(-1), name = WEIGHTS[weight], words = lettersOf(text);
  const file = `${own}.woff2`, data = fs.readFileSync(new URL(file, folder)), face = readWoff2(data);
  bytes += data.length;
  const missing = words.filter((c) => !face.characters.includes(c));
  const extra = face.characters.filter((c) => !words.includes(c));
  assert.ok(!missing.length && !extra.length, `${file} lacks ${show(missing)} and has besides ${show(extra)}: run sh src/home-page/fonts/make.sh`);

  // The names that a face can have, by their numbers in the table (OpenType, "name")
  const says = (id) => (face.names[id] ?? []).join(' ');
  assert.equal(says(1), FAMILY, `${file}: the family`);
  assert.ok(says(3).includes(name), `${file}: its own name, "${says(3)}", is not that of the weight ${weight}`);
  assert.match(says(14), /^https?:\/\/(scripts\.sil\.org|openfontlicense\.org)\b/, `${file}: the address of the license`);
  const [, reserved] = /^\(c\) .*Adobe.* with Reserved Font Name '([^']+)'/.exec(says(0)) ?? [];
  assert.ok(reserved, `${file}: the copyright, with the name that it reserves, is "${says(0)}"`);
  for (const id of [1, 3, 4, 6, 16, 18, 21]) for (const kept of [reserved, 'Noto']) {
    assert.ok(!says(id).toLowerCase().includes(kept.toLowerCase()), `${file}: name ${id} is "${says(id)}", which holds "${kept}", the name of the face that it was made from`);
  }
}
console.log(`test-home-fonts: ok; ${Object.keys(FACES).length} files, ${bytes} bytes, ${lettersOf('chars.txt').length} characters`);
