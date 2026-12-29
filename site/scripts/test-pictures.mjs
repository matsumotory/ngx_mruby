// What pictures.mjs does with the pictures that are there, those that come, and those that do not (no browser, no build).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const script = path.resolve(new URL('.', import.meta.url).pathname, 'pictures.mjs'), root = fs.mkdtempSync(path.join(os.tmpdir(), 'test-pictures-'));
const hashOf = (text) => createHash('sha256').update(text).digest('hex');
// Two forms with two runs of two pictures each, in one codec and one size, and one of them with its machine
const FILES = { 'pc-machine': 'the shape', 'pc-av1-small-00': 'the first', 'pc-av1-small-01': 'the second of them', 'phone-av1-small-00': 'a tall one', 'phone-av1-small-01': 'another tall one' };
const indexOf = (form, files) => JSON.stringify({ machine: files[`${form}-machine`]?.length, runs: [0, 2], codecs: { av1: [{ sizes: Object.keys(FILES).filter((name) => name.startsWith(`${form}-av1`)).flatMap((name) => [3, files[name].length - 3]) }] } });
const built = (name) => `${name}.Ab-_1234.bin`, listOf = (files) => JSON.stringify(Object.fromEntries(Object.entries(files).map(([name, text]) => [built(name), hashOf(text)])));

// What the host serves. `cuts` connections end before the answer, and `asked` has the addresses.
const served = new Map();
let cuts = 0, asked = [];
const server = http.createServer((request, response) => {
  asked.push(request.url);
  if (cuts && cuts--) return request.socket.destroy();
  const text = served.get(request.url);
  return text === undefined ? response.writeHead(404).end() : response.end(text);
});
await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
const host = `http://127.0.0.1:${server.address().port}`;
function serve(files, list = listOf(files)) {
  served.clear();
  served.set(`/lists/${hashOf(list)}.json`, list);
  for (const [name, text] of Object.entries(files)) served.set(`/_astro/${built(name)}`, text);
  asked = [];
  return hashOf(list);
}
/** A reel/ with the indexes of `files` and what `there` names of them */
function make(name, list, files = FILES, there = {}) {
  const reel = path.join(root, name, 'reel');
  fs.mkdirSync(reel, { recursive: true });
  for (const form of ['pc', 'phone']) fs.writeFileSync(path.join(reel, `${form}.json`), indexOf(form, files));
  fs.writeFileSync(path.join(reel, 'source.json'), JSON.stringify({ host, list }));
  for (const [file, text] of Object.entries(there)) fs.writeFileSync(path.join(reel, `${file}.bin`), text);
  return reel;
}
const run = (reel, more = {}, ...args) => new Promise((resolve) => {
  execFile(process.execPath, [script, ...args], { env: { ...process.env, NGX_MRUBY_SITE_REEL: reel, ...more } }, (error, out, wrong) => resolve({ status: error?.code ?? 0, said: out + wrong }));
});
const inside = (reel) => Object.fromEntries(fs.readdirSync(reel).filter((name) => name.endsWith('.bin')).map((name) => [name.replace('.bin', ''), fs.readFileSync(path.join(reel, name), 'utf8')]));
const beside = (reel) => fs.readdirSync(path.dirname(reel));
const CASES = {
  async 'all of them come, also when connections are cut'() {
    const reel = make('all', serve(FILES));
    cuts = 2;
    assert.equal((await run(reel, {}, '--check')).status, 1, 'the check says that they are missing');
    const { status, said } = await run(reel);
    assert.deepEqual([status, inside(reel), beside(reel)], [0, FILES, ['reel']], said);
    assert.equal((await run(reel, {}, '--check')).status, 0, 'they are there');
    asked = [];
    assert.deepEqual([(await run(reel)).status, asked], [0, []], 'nothing is asked for again');
  },
  async 'pictures that were just made stay, and only the missing ones come'() {
    const own = { ...FILES, 'pc-av1-small-00': 'made on this machine', 'pc-av1-small-01': 'made here as well' };
    const reel = make('own', serve(FILES), own, { 'pc-machine': own['pc-machine'], 'pc-av1-small-00': own['pc-av1-small-00'], 'pc-av1-small-01': own['pc-av1-small-01'] });
    const { status, said } = await run(reel);
    assert.deepEqual([status, inside(reel), asked.filter((address) => /\/pc-/.test(address))], [0, own, []], said);
  },
  async 'nothing changes when one of them is not right'() {
    const there = { 'pc-av1-small-00': FILES['pc-av1-small-00'], 'phone-av1-small-00': 'an old one', 'pc-av1-full-07': 'no index names it' };
    const wrong = make('another picture', serve(FILES), FILES, there);
    served.set(`/_astro/${built('phone-av1-small-01')}`, 'one that is not so');
    const other = await run(wrong);
    assert.deepEqual([other.status, inside(wrong), beside(wrong)], [1, there, ['reel']], other.said);
    assert.match(other.said, /phone-av1-small-01\.Ab-_1234\.bin is not the one that was made/);
    const { 'phone-av1-small-01': _, ...fewer } = FILES, short = make('a list without one', serve(fewer), FILES, there), left = await run(short);
    assert.deepEqual([left.status, inside(short)], [1, there], left.said);
    assert.match(left.said, /does not have phone-av1-small-01\.bin/);
    const longer = make('another index', serve({ ...FILES, 'phone-av1-small-01': 'longer than its index says' }), FILES, there), long = await run(longer);
    assert.deepEqual([long.status, inside(longer)], [1, there], long.said);
    assert.match(long.said, /phone-av1-small-01\.bin of the list \w+ is not the one of its index/);
  },
  async 'a list that is not one of pictures writes nothing, whether it comes or was there'() {
    for (const [name, list] of Object.entries({ outside: JSON.stringify({ '../outside.bin': hashOf('x') }), twice: JSON.stringify({ 'pc-av1-small-00.a.bin': hashOf('x'), 'pc-av1-small-00.b.bin': hashOf('x') }), empty: '{}' })) {
      for (const isThere of [false, true]) {
        const reel = make(`${name} ${isThere}`, serve(FILES, list));
        if (isThere) fs.writeFileSync(path.join(reel, '.list.json'), list);
        const { status, said } = await run(reel);
        assert.deepEqual([status, inside(reel), beside(reel)], [1, {}, ['reel']], said);
        assert.match(said, /is not one of pictures|does not have/);
      }
    }
  },
  async 'two at once, and what a stopped one has left'() {
    const reel = make('two', serve(FILES), FILES, { 'pc-av1-full-07': 'no index names it' }), old = path.join(path.dirname(reel), '.pictures-old');
    fs.mkdirSync(old);
    fs.utimesSync(old, new Date(0), new Date(0));
    const both = await Promise.all([run(reel), run(reel)]);
    assert.deepEqual([both.map(({ status }) => status), inside(reel), beside(reel)], [[0, 0], FILES, ['reel']], both.map(({ said }) => said).join());
    // One of them fails, and does not take away what the other one brings.
    const half = make('one of two', serve(FILES)), none = path.join(root, 'nothing');
    fs.mkdirSync(none);
    const [right, wrong] = await Promise.all([run(half), run(half, { NGX_MRUBY_SITE_MEDIA: none })]);
    assert.deepEqual([right.status, inside(half), beside(half)], [0, FILES, ['reel']], right.said + wrong.said);
  },
  async 'a folder stands for the host'() {
    const reel = make('folder', serve(FILES)), folder = path.join(root, 'media');
    for (const [address, text] of served) {
      fs.mkdirSync(path.dirname(path.join(folder, address)), { recursive: true });
      fs.writeFileSync(path.join(folder, address), text);
    }
    asked = [];
    const { status, said } = await run(reel, { NGX_MRUBY_SITE_MEDIA: folder });
    assert.deepEqual([status, inside(reel), asked], [0, FILES, []], said);
    const none = make('none', '0'.repeat(64)), gone = await run(none, { NGX_MRUBY_SITE_MEDIA: folder });
    assert.deepEqual([gone.status, inside(none)], [1, {}], gone.said);
  },
};
try {
  for (const [name, check] of Object.entries(CASES)) await check().catch((error) => { throw new Error(`${name}: ${error.message}`); });
  console.log(`test-pictures: ok; ${Object.keys(CASES).length} cases`);
} finally {
  server.close();
  fs.rmSync(root, { recursive: true, force: true });
}
