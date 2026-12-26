// The faces of src/home-page/fonts/, which subset.sh there makes: each has
// the characters that it should and no others, says whose it is and under
// which license, and does not carry a name that its license reserves. A
// change of chars.txt fails here until subset.sh has run.
//
//   node scripts/test-home-fonts.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { readWoff2 } from './lib/woff2.mjs';

const folder = new URL('../src/home-page/fonts/', import.meta.url);
const read = (name) => fs.readFileSync(new URL(name, folder), 'utf8');
const ASCII = Array.from({ length: 0x7f - 0x20 }, (_, i) => 0x20 + i);
const words = [...read('chars.txt').replaceAll('\n', '')].map((c) => c.codePointAt(0));
const show = (list) => list.map((c) => `${String.fromCodePoint(c)} (U+${c.toString(16).toUpperCase().padStart(4, '0')})`).join(', ') || 'none';

const FACES = {
  'zen-kaku-gothic-new-500': { characters: words, family: 'Zen Kaku Gothic New Medium', license: 'OFL-zen-kaku-gothic-new.txt', holder: 'The Zen' },
  'ngx-mono-500': { characters: ASCII, family: 'ngx Mono', license: 'OFL-ibm-plex-mono.txt', holder: 'IBM Corp.' },
  'barlow-condensed-500': { characters: ASCII, family: 'Barlow Condensed Medium', license: 'OFL-barlow-condensed.txt', holder: 'The Barlow Project Authors' },
  'barlow-condensed-600': { characters: ASCII, family: 'Barlow Condensed SemiBold', license: 'OFL-barlow-condensed.txt', holder: 'The Barlow Project Authors' },
};

const files = fs.readdirSync(folder);
assert.deepEqual(files.filter((f) => f.endsWith('.woff2')).sort(), Object.keys(FACES).map((name) => `${name}.woff2`).sort(), 'the faces of the folder');
assert.deepEqual(files.filter((f) => f.startsWith('OFL-')).sort(), [...new Set(Object.values(FACES).map((face) => face.license))].sort(), 'the licenses of the folder');
assert.equal(new Set(words).size, words.length, 'chars.txt names a character twice');

let bytes = 0;
for (const [name, { characters, family, license, holder }] of Object.entries(FACES)) {
  const file = fs.readFileSync(new URL(`${name}.woff2`, folder));
  bytes += file.length;
  const face = readWoff2(file);
  const missing = characters.filter((c) => !face.characters.includes(c));
  const extra = face.characters.filter((c) => !characters.includes(c));
  assert.ok(!missing.length && !extra.length, `${name}.woff2 lacks ${show(missing)} and has besides ${show(extra)}: run sh src/home-page/fonts/subset.sh`);

  const [text, says] = [read(license), (id) => (face.names[id] ?? []).join(' ')];
  assert.equal(says(1), family, `${name}: the family`);
  assert.match(says(0), /^Copyright/, `${name}: the copyright`);
  assert.ok(says(0).includes(holder) && text.split('\n')[0].includes(holder), `${name}: ${holder} in the copyright of the face and of ${license}`);
  assert.match(says(13), /SIL Open Font License, Version 1\.1/, `${name}: the license`);
  assert.match(text, /^SIL OPEN FONT LICENSE Version 1\.1 - 26 February 2007$/m, `${license}: the text of the license`);
  for (const [, reserved] of text.split('\n\n')[0].matchAll(/Reserved Font Name "([^"]+)"/g)) {
    for (const id of [1, 3, 4, 6, 16, 18, 21]) assert.ok(!says(id).toLowerCase().includes(reserved.toLowerCase()), `${name}: name ${id} is "${says(id)}", but ${license} reserves "${reserved}"`);
  }
}
console.log(`test-home-fonts: ok; ${Object.keys(FACES).length} faces, ${bytes} bytes, ${words.length} characters for the words`);
