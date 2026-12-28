#!/usr/bin/env node
//
// The pictures of the way around the engine of the home pages (src/home-page/film/reel/*.bin). They are not in this
// repository: they are tens of megabytes, more with each version of them, and a clone has all versions of all branches, also
// for somebody who only builds ngx_mruby. reel/source.json names the host that serves them to the readers (MEDIA in
// src/home-page/film/index.js), and the SHA-256 of the list of this version, which has that of each file. So what comes is
// what was made, wherever it comes from.
//
//   node scripts/pictures.mjs             brings them where they are missing; npm run build begins with it
//   node scripts/pictures.mjs --check     says whether they are there
//   node scripts/pictures.mjs --built     says whether the list has every one that dist/ has, by the names of the build
//   node scripts/pictures.mjs --into DIR  puts those of dist/ and their list into DIR, a checkout of what the host serves, and
//                                         the list into reel/source.json; commit and push them there first
//
// They are there when each file that an index names (reel/pc.json, reel/phone.json) has the length that it says, and there is
// no other one. So pictures that one has just made (art/film/make.mjs) stay: their index comes with them. Without the network,
// NGX_MRUBY_SITE_MEDIA names a folder with what the host serves.
//
// It exits 1 when something is missing.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.env.NGX_MRUBY_SITE_VERSION === '2') process.exit(0); // The 2.x pages have no home page of this kind.

const site = path.resolve(fileURLToPath(import.meta.url), '../..'), reel = path.join(site, 'src/home-page/film/reel'), [what, into] = process.argv.slice(2);
const SIZES = ['small', 'full', 'fine'], TOGETHER = 12, SOURCE = path.join(reel, 'source.json'), LIST = path.join(reel, '.list.json'); // the list that has come last
const { host, list } = JSON.parse(fs.readFileSync(SOURCE, 'utf8'));
const isPicture = (name) => /^(pc|phone)-(av1|h265)-(small|full|fine)-\d+\.[\w-]+\.bin$/.test(name), plain = (name) => name.replace(/^([^.]+)\..*$/, '$1.bin');
const hashOf = (bytes) => createHash('sha256').update(bytes).digest('hex');
const end = (message, status) => { (status ? console.error : console.log)(`pictures: ${message}`); process.exit(status); };

/** What is wrong with the files, or null */
function trouble() {
  const wanted = new Map();
  for (const form of ['pc', 'phone']) {
    const { runs, codecs } = JSON.parse(fs.readFileSync(path.join(reel, `${form}.json`), 'utf8'));
    for (const [codec, kinds] of Object.entries(codecs)) {
      kinds.forEach(({ sizes }, kind) => runs.forEach((first, n) => {
        const length = sizes.slice(first, runs[n + 1]).reduce((sum, one) => sum + one, 0);
        if (length) wanted.set(`${form}-${codec}-${SIZES[kind]}-${String(n).padStart(2, '0')}.bin`, length);
      }));
    }
  }
  const there = new Set(fs.readdirSync(reel).filter((name) => name.endsWith('.bin')));
  for (const [name, length] of wanted) {
    if (!there.has(name)) return `${name} is missing`;
    if (fs.statSync(path.join(reel, name)).size !== length) return `${name} is not the one of its index`;
  }
  const more = [...there].find((name) => !wanted.has(name));
  return more ? `no index names ${more}` : null;
}
/** What the host serves at a path, or the folder that stands for it has there. It is the one that was made, or an error. */
async function bring(address, hash) {
  const folder = process.env.NGX_MRUBY_SITE_MEDIA;
  for (let tries = 1; ; tries++) {
    try {
      let bytes;
      if (folder) bytes = fs.readFileSync(path.join(folder, address));
      else {
        const answer = await fetch(`${host}/${address}`, { signal: AbortSignal.timeout(60_000) });
        if (!answer.ok) throw new Error(`${host}/${address} answers ${answer.status}`);
        bytes = Buffer.from(await answer.arrayBuffer());
      }
      if (hashOf(bytes) !== hash) throw new Error(`${address} is not the one that was made`);
      return bytes;
    } catch (error) {
      if (folder || tries === 3) throw error;
      await new Promise((resolve) => { setTimeout(resolve, 1000 * tries); });
    }
  }
}
/** The list of this version: the names that the build gives the files, each with its SHA-256 */
async function listed() {
  if (fs.existsSync(LIST) && hashOf(fs.readFileSync(LIST)) === list) return JSON.parse(fs.readFileSync(LIST, 'utf8'));
  const bytes = await bring(`lists/${list}.json`, list), files = JSON.parse(bytes);
  if (!Object.keys(files).every(isPicture)) throw new Error('the list names something else');
  fs.writeFileSync(LIST, bytes);
  return files;
}

if (what === '--built' || what === '--into') {
  const folder = path.join(site, 'dist/_astro'), built = Object.fromEntries(fs.readdirSync(folder).filter(isPicture).sort().map((name) => [name, hashOf(fs.readFileSync(path.join(folder, name)))]));
  if (what === '--into') {
    const text = `${JSON.stringify(built, null, 0).replaceAll(',', ',\n')}\n`, own = hashOf(text);
    for (const name of ['_astro', 'lists']) fs.mkdirSync(path.join(into, name), { recursive: true });
    for (const name of Object.keys(built)) fs.copyFileSync(path.join(folder, name), path.join(into, '_astro', name));
    fs.writeFileSync(path.join(into, 'lists', `${own}.json`), text);
    fs.writeFileSync(SOURCE, `${JSON.stringify({ host, list: own }, null, 2)}\n`);
    end(`${Object.keys(built).length} files and their list ${own.slice(0, 10)} are in ${into}, and reel/source.json names it; commit and push them there`, 0);
  }
  const files = await listed().catch((error) => end(`the list ${list.slice(0, 10)} does not come: ${error.message}`, 1));
  const missing = Object.keys(built).filter((name) => files[name] !== built[name]);
  if (missing.length) end(`${missing.length} of the built files are not in the list ${list.slice(0, 10)}, for example ${missing[0]} (--into)`, 1);
  end(`ok; the list ${list.slice(0, 10)} has all ${Object.keys(built).length} files of the build`, 0);
}
let wrong = trouble();
if (wrong && what !== '--check') {
  console.log(`pictures: ${wrong}; bringing them from ${process.env.NGX_MRUBY_SITE_MEDIA ?? host}`);
  try {
    const files = Object.entries(await listed()), folder = fs.mkdtempSync(path.join(reel, '.coming-'));
    try {
      await Promise.all(Array.from({ length: TOGETHER }, async () => {
        for (let next = files.pop(); next; next = files.pop()) fs.writeFileSync(path.join(folder, plain(next[0])), await bring(`_astro/${next[0]}`, next[1]));
      }));
      for (const name of fs.readdirSync(reel)) if (name.endsWith('.bin')) fs.rmSync(path.join(reel, name));
      for (const name of fs.readdirSync(folder)) fs.renameSync(path.join(folder, name), path.join(reel, name));
    } finally {
      fs.rmSync(folder, { recursive: true, force: true });
    }
    wrong = trouble();
  } catch (error) {
    wrong = `they do not come: ${error.message.split('\n')[0]}`;
  }
}
if (wrong) end(`${wrong}. npm run pictures brings them from the network, or from the folder that NGX_MRUBY_SITE_MEDIA names.`, 1);
const files = fs.readdirSync(reel).filter((name) => name.endsWith('.bin'));
end(`ok; ${files.length} files, ${(files.reduce((sum, name) => sum + fs.statSync(path.join(reel, name)).size, 0) / 1e6).toFixed(1)} MB`, 0);
