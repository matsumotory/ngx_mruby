#!/usr/bin/env node
//
// The pictures of the way around the engine of the home pages, and the shape of the machine that moves between them
// (src/home-page/film/reel/*.bin). They are not in this
// repository: they are tens of megabytes, more with each version of them, and a clone has all versions of all branches, also
// for somebody who only builds ngx_mruby. reel/source.json names the host that serves them to the readers (film/host.js), and
// the SHA-256 of the list of this version, which has that of each file. So what comes is what was made, wherever it comes from.
//
//   node scripts/pictures.mjs             brings those that are missing; npm run build begins with it
//   node scripts/pictures.mjs --check     says whether they are there
//   node scripts/pictures.mjs --built     says whether the list has every one that dist/ has, by the names of the build
//   node scripts/pictures.mjs --into DIR  puts those of dist/ and their list into DIR, a checkout of what the host serves, and
//                                         the list into reel/source.json; commit and push them there first
//
// They are there when each file that an index names (reel/pc.json, reel/phone.json) has the length that it says, and there is
// no other one. A file that is right stays, so pictures that one has just made (art/film/make.mjs) stay with their index. The
// others come first beside reel/, and go there when all of them are right. Without the network, NGX_MRUBY_SITE_MEDIA names a
// folder with what the host serves. NGX_MRUBY_SITE_REEL names another reel/, for test-pictures.mjs.
//
// It exits 1 when something is missing.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.env.NGX_MRUBY_SITE_VERSION === '2') process.exit(0); // The 2.x pages have no home page of this kind.

const site = path.resolve(fileURLToPath(import.meta.url), '../..'), reel = process.env.NGX_MRUBY_SITE_REEL || path.join(site, 'src/home-page/film/reel'), [what, into] = process.argv.slice(2);
const SIZES = ['small', 'full', 'fine'], TOGETHER = 12, COMING = '.pictures-', SOURCE = path.join(reel, 'source.json'), LIST = path.join(reel, '.list.json'); // the list that has come last
const { host, list } = JSON.parse(fs.readFileSync(SOURCE, 'utf8'));
const NAME = /^((?:pc|phone)-(?:machine|(?:av1|h265)-(?:small|full|fine)-\d+))\.[\w-]+\.bin$/, plain = (name) => `${NAME.exec(name)[1]}.bin`;
const hashOf = (bytes) => createHash('sha256').update(bytes).digest('hex'), binsOf = (folder) => fs.readdirSync(folder).filter((name) => name.endsWith('.bin'));
const end = (message, status) => { (status ? console.error : console.log)(`pictures: ${message}`); process.exit(status); };

/** The files that the indexes name, with their lengths */
function wanted() {
  const all = new Map();
  for (const form of ['pc', 'phone']) {
    const { runs, codecs, machine } = JSON.parse(fs.readFileSync(path.join(reel, `${form}.json`), 'utf8'));
    if (machine) all.set(`${form}-machine.bin`, machine);
    for (const [codec, kinds] of Object.entries(codecs)) {
      kinds.forEach(({ sizes }, kind) => runs.forEach((first, n) => {
        const length = sizes.slice(first, runs[n + 1]).reduce((sum, one) => sum + one, 0);
        if (length) all.set(`${form}-${codec}-${SIZES[kind]}-${String(n).padStart(2, '0')}.bin`, length);
      }));
    }
  }
  return all;
}
/** Those that are not there, or not as long as their index says, and those that no index names */
function compare() {
  const all = wanted(), there = new Set(binsOf(reel));
  const wrong = [...all].filter(([name, length]) => !there.has(name) || fs.statSync(path.join(reel, name)).size !== length).map(([name]) => name);
  return { all, wrong, more: [...there].filter((name) => !all.has(name)) };
}
const trouble = ({ wrong, more }) => (wrong.length ? `${wrong.length} are missing or not those of their index, for example ${wrong[0]}` : more.length ? `no index names ${more[0]}` : null);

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
  const isThere = fs.existsSync(LIST) && hashOf(fs.readFileSync(LIST)) === list, bytes = isThere ? fs.readFileSync(LIST) : await bring(`lists/${list}.json`, list), files = JSON.parse(bytes), names = Object.keys(files);
  if (!names.every((name) => NAME.test(name) && /^[0-9a-f]{64}$/.test(files[name])) || new Set(names.map(plain)).size !== names.length) throw new Error(`the list ${list.slice(0, 10)} is not one of pictures`);
  if (!isThere) fs.writeFileSync(LIST, bytes);
  return files;
}
/** Brings what is missing. Nothing of reel/ changes before all of it is there and right. */
async function complete({ all, wrong, more }) {
  const beside = path.dirname(reel), folder = fs.mkdtempSync(path.join(beside, COMING));
  try {
    // What a run that has been stopped has left. Those of runs at the same time are younger, and can go at any moment.
    for (const name of fs.readdirSync(beside).filter((one) => one.startsWith(COMING))) {
      const at = fs.statSync(path.join(beside, name), { throwIfNoEntry: false })?.mtimeMs ?? Infinity;
      if (Date.now() - at > 3600_000) fs.rmSync(path.join(beside, name), { recursive: true, force: true });
    }
    if (wrong.length) {
      const files = await listed(), named = new Map(Object.keys(files).map((name) => [plain(name), name])), missing = wrong.find((name) => !named.has(name)), todo = [...wrong];
      if (missing) throw new Error(`the list ${list.slice(0, 10)} does not have ${missing}`);
      await Promise.all(Array.from({ length: TOGETHER }, async () => {
        for (let name = todo.pop(); name; name = todo.pop()) {
          const bytes = await bring(`_astro/${named.get(name)}`, files[named.get(name)]);
          if (bytes.length !== all.get(name)) throw new Error(`${name} of the list ${list.slice(0, 10)} is not the one of its index`);
          fs.writeFileSync(path.join(folder, name), bytes);
        }
      }));
      for (const name of wrong) fs.renameSync(path.join(folder, name), path.join(reel, name));
    }
    for (const name of more) fs.rmSync(path.join(reel, name), { force: true });
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

if (what === '--built' || what === '--into') {
  const folder = path.join(site, 'dist/_astro'), built = Object.fromEntries(fs.readdirSync(folder).filter((name) => NAME.test(name)).sort().map((name) => [name, hashOf(fs.readFileSync(path.join(folder, name)))]));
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
const state = compare();
let problem = trouble(state);
if (problem && what !== '--check') {
  console.log(`pictures: ${problem}; bringing them from ${process.env.NGX_MRUBY_SITE_MEDIA ?? host}`);
  problem = await complete(state).then(() => trouble(compare()), (error) => `they do not come: ${error.message.split('\n')[0]}`);
}
if (problem) end(`${problem}. npm run pictures brings them from the network, or from the folder that NGX_MRUBY_SITE_MEDIA names.`, 1);
const there = binsOf(reel);
end(`ok; ${there.length} files, ${(there.reduce((sum, name) => sum + fs.statSync(path.join(reel, name)).size, 0) / 1e6).toFixed(1)} MB`, 0);
