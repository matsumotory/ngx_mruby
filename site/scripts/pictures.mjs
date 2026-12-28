#!/usr/bin/env node
//
// The pictures of the way around the engine of the home pages (src/home-page/film/reel/*.bin). They are not in this
// repository: they are tens of megabytes, more with each version of them, and a clone has all versions of all branches, also
// for somebody who only builds ngx_mruby. reel/source.json names the repository that has them, and the commit, by which git
// checks what comes. A host for large files serves that repository to the readers (MEDIA in src/home-page/film/index.js).
//
//   node scripts/pictures.mjs             brings them where they are missing; npm run build begins with it
//   node scripts/pictures.mjs --check     says whether they are there
//   node scripts/pictures.mjs --built     says whether that commit has every one that dist/ has, by the names of the build
//   node scripts/pictures.mjs --into DIR  puts those of dist/ into DIR, a clone of that repository, to be committed there
//
// They are there when each file that an index names (reel/pc.json, reel/phone.json) has the length that it says, and there is
// no other one. So pictures that one has just made (art/film/make.mjs) stay: their index comes with them. Without the network,
// NGX_MRUBY_SITE_MEDIA names a clone of that repository.
//
// It exits 1 when something is missing.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.env.NGX_MRUBY_SITE_VERSION === '2') process.exit(0); // The 2.x pages have no home page of this kind.

const site = path.resolve(fileURLToPath(import.meta.url), '../..'), reel = path.join(site, 'src/home-page/film/reel'), [what, into] = process.argv.slice(2);
const SIZES = ['small', 'full', 'fine'], NAMES = path.join(reel, '.names.json'); // the names that the build gives them, as the commit has them
const { repository, commit } = JSON.parse(fs.readFileSync(path.join(reel, 'source.json'), 'utf8'));
const isPicture = (name) => /^(pc|phone)-(av1|h265)-(small|full|fine)-\d+\..*bin$/.test(name), plain = (name) => name.replace(/^([^.]+)\..*$/, '$1.bin');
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

if (what === '--built' || what === '--into') {
  const folder = path.join(site, 'dist/_astro'), built = fs.readdirSync(folder).filter(isPicture).sort();
  if (what === '--into') {
    fs.mkdirSync(path.join(into, '_astro'), { recursive: true });
    for (const name of built) fs.copyFileSync(path.join(folder, name), path.join(into, '_astro', name));
    fs.writeFileSync(path.join(into, 'site.json'), `${JSON.stringify(built, null, 0).replaceAll(',', ',\n')}\n`);
    end(`${built.length} files are in ${into}; commit and push them there, and write the commit into reel/source.json`, 0);
  }
  const { commit: at, names } = fs.existsSync(NAMES) ? JSON.parse(fs.readFileSync(NAMES, 'utf8')) : {}, own = new Set(names);
  if (at !== commit) end(`the names of the commit ${commit.slice(0, 10)} are not there: remove a file of reel/ and run npm run pictures`, 1);
  const missing = built.filter((name) => !own.has(name));
  if (missing.length) end(`${missing.length} of the built files are not in the commit ${commit.slice(0, 10)}, for example ${missing[0]} (--into)`, 1);
  end(`ok; the commit ${commit.slice(0, 10)} has all ${built.length} files of the build`, 0);
}
let wrong = trouble() ?? (what !== '--check' && !fs.existsSync(NAMES) ? 'their names are not there' : null);
if (wrong && what !== '--check') {
  const from = process.env.NGX_MRUBY_SITE_MEDIA || repository, folder = fs.mkdtempSync(path.join(os.tmpdir(), 'pictures-'));
  const git = (...all) => execFileSync('git', ['-C', folder, ...all], { stdio: ['ignore', 'ignore', 'inherit'] });
  console.log(`pictures: ${wrong}; bringing them from ${from} at ${commit.slice(0, 10)}`);
  try {
    git('init', '--quiet');
    git('fetch', '--quiet', '--depth', '1', from, commit);
    git('checkout', '--quiet', '--detach', commit);
    const names = JSON.parse(fs.readFileSync(path.join(folder, 'site.json'), 'utf8'));
    if (!names.every(isPicture)) throw new Error('site.json names something else');
    for (const name of fs.readdirSync(reel)) if (name.endsWith('.bin')) fs.rmSync(path.join(reel, name));
    for (const name of names) fs.copyFileSync(path.join(folder, '_astro', name), path.join(reel, plain(name)));
    fs.writeFileSync(NAMES, JSON.stringify({ commit, names }));
    wrong = trouble();
  } catch (error) {
    wrong = `they do not come: ${error.message.split('\n')[0]}`;
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}
if (wrong) end(`${wrong}. npm run pictures brings them from the network, or from the clone that NGX_MRUBY_SITE_MEDIA names.`, 1);
const files = fs.readdirSync(reel).filter((name) => name.endsWith('.bin'));
end(`ok; ${files.length} files, ${(files.reduce((sum, name) => sum + fs.statSync(path.join(reel, name)).size, 0) / 1e6).toFixed(1)} MB`, 0);
