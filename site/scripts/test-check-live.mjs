// Checks the wait of check-live.mjs for the pages of lib/live-pages.mjs.
// A temporary build holds an index.html for each route, and a local server
// answers each route with it, or, for the routes given, with a copy that
// differs in one byte (the earlier build that a CDN still caches) the
// first N times. check-live.mjs runs against it with --only-pages and
// --interval 1, as against the published site.
//   /ja/ is the earlier build twice: exit 0 at the third attempt
//   /ja/ is the earlier build at every attempt: exit 1 after --wait
//   --wait 0 with /ja/ the earlier build once: exit 1 after one attempt
//   nothing listens on the port: exit 1 after --wait, every attempt
//     printed with its error and no stack trace
//   /ja/ accepted and never answered, with --fetch-timeout 1: exit 1
//     after --wait and at most one --fetch-timeout more, each attempt of
//     /ja/ printed as stopped by the timeout (a run that has not ended
//     after 30 s is killed and fails the test)
//   a missing index.html: exit 1 at once, without a wait
//   --wait x, --fetch-timeout 0: exit 2 with the reason
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { LIVE_ROUTES } from './lib/live-pages.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const dist = fs.mkdtempSync(path.join(os.tmpdir(), 'test-check-live-'));
for (const route of LIVE_ROUTES) {
  fs.mkdirSync(path.join(dist, route), { recursive: true });
  fs.writeFileSync(path.join(dist, route, 'index.html'), `<!doctype html><title>${route}</title><p data-release="v9.9.9">${route}</p>\n`);
}
const earlier = (bytes) => Buffer.from(bytes.toString().replace('v9.9.9', 'v9.9.8'));

// stale: { route: times } answers route with the earlier build that many
// times (Infinity: always). silent: routes whose requests are accepted and
// never answered.
async function origin(stale, silent = []) {
  const seen = {};
  const server = http.createServer((request, response) => {
    const route = new URL(request.url, 'http://x').pathname;
    const file = path.join(dist, route, 'index.html');
    if (!LIVE_ROUTES.includes(route) || !fs.existsSync(file)) return response.writeHead(404).end();
    seen[route] = (seen[route] ?? 0) + 1;
    if (silent.includes(route)) return;
    const bytes = fs.readFileSync(file);
    response.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'max-age=600', 'x-cache': seen[route] <= (stale[route] ?? 0) ? 'HIT' : 'MISS' });
    response.end(seen[route] <= (stale[route] ?? 0) ? earlier(bytes) : bytes);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, seen, close: () => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }) };
}

// A run that has not ended after 30 s is killed (killed: true), so that a
// fetch without a timeout fails the test instead of stopping it.
function run(name, url, extra) {
  const started = Date.now();
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [path.join(site, 'scripts/check-live.mjs'), '--only-pages', '--dist', dist, '--url', url, '--interval', '1', ...extra], { cwd: site });
    let killed = false;
    const limit = setTimeout(() => { killed = true; p.kill('SIGKILL'); }, 30_000);
    let stdout = '', stderr = '';
    p.stdout.on('data', (d) => { stdout += d; });
    p.stderr.on('data', (d) => { stderr += d; });
    p.on('close', (code) => {
      clearTimeout(limit);
      const seconds = (Date.now() - started) / 1000;
      const attempts = (stdout.match(/ attempt \d+ at /g) ?? []).length;
      console.log(`test-check-live: ${name}: ${killed ? 'killed after 30 s' : `exit ${code}`} in ${seconds.toFixed(1)} s, ${attempts} attempt(s); last line: ${(stdout.trim().split('\n').pop() || stderr.trim().split('\n').pop())}`);
      resolve({ code, stdout, stderr, seconds, attempts, killed });
    });
  });
}

try {
  {
    const server = await origin({ '/ja/': 2 });
    const r = await run('/ja/ earlier twice', server.url, ['--wait', '20']);
    await server.close();
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(r.attempts, 3);
    assert.match(r.stdout, /attempt 1 at 0 s: 9 of 10 pages are the build; not yet:\n {2}\/ja\/: 200, .*x-cache HIT/);
    assert.match(r.stdout, /attempt 3 at \d+ s: 10 of 10 pages are the build\n/);
    assert.equal(server.seen['/'], 1, 'a page that is the build is not fetched again');
    assert.equal(server.seen['/ja/'], 3);
    assert.match(r.stdout, /check-live: ok/);
  }
  {
    const server = await origin({ '/ja/start/': Infinity });
    const r = await run('/ja/start/ never the build', server.url, ['--wait', '3']);
    await server.close();
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.ok(r.seconds >= 3 && r.seconds < 10, `${r.seconds} s`);
    assert.ok(r.attempts >= 3, `${r.attempts} attempts`);
    assert.match(r.stdout, /\/ja\/start\/: the body \(200, .*\) differs from .*index\.html \(\d+ bytes\) at the last of \d+ attempts, 3 s after the first/);
    assert.equal(r.stderr, '');
  }
  {
    const server = await origin({ '/ja/': 1 });
    const r = await run('--wait 0', server.url, ['--wait', '0']);
    await server.close();
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.equal(r.attempts, 1);
    assert.match(r.stdout, /at the last of 1 attempts, 0 s after the first/);
  }
  {
    const closed = await origin({});
    await closed.close();
    const r = await run('nothing listens', closed.url, ['--wait', '2']);
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.ok(r.attempts >= 2, `${r.attempts} attempts`);
    assert.match(r.stdout, / {2}\/: the fetch failed: ECONNREFUSED/);
    assert.match(r.stdout, /\/ja\/: the fetch failed: ECONNREFUSED.* at the last of \d+ attempts, 2 s after the first/);
    assert.equal(r.stderr, '', 'no stack trace');
  }
  {
    const server = await origin({}, ['/ja/']);
    const r = await run('/ja/ never answers', server.url, ['--wait', '3', '--fetch-timeout', '1']);
    await server.close();
    assert.equal(r.killed, false, `the run did not end: ${r.stdout}${r.stderr}`);
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.ok(r.seconds >= 3 && r.seconds < 10, `${r.seconds} s`);
    assert.ok(r.attempts >= 2, `${r.attempts} attempts`);
    assert.equal(server.seen['/'], 1, 'a page that is the build is not fetched again');
    assert.equal(server.seen['/ja/'], r.attempts);
    assert.match(r.stdout, /attempt 1 at 0 s: 9 of 10 pages are the build; not yet:\n {2}\/ja\/: the fetch failed: TimeoutError/);
    assert.match(r.stdout, /\/ja\/: the fetch failed: TimeoutError: .* at the last of \d+ attempts, \d+ s after the first/);
    assert.equal(r.stderr, '', 'no stack trace');
  }
  {
    const server = await origin({});
    const route = '/v2/ja/';
    const file = path.join(dist, route, 'index.html');
    const saved = fs.readFileSync(file);
    fs.rmSync(file);
    const r = await run('a missing index.html', server.url, ['--wait', '20']);
    fs.writeFileSync(file, saved);
    await server.close();
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.equal(r.attempts, 1);
    assert.match(r.stdout, /v2\/ja\/index\.html is missing/);
  }
  {
    const r = await run('--wait x', 'http://127.0.0.1:9', ['--wait', 'x']);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--wait takes a whole number of seconds, not "x"/);
  }
  {
    const r = await run('--fetch-timeout 0', 'http://127.0.0.1:9', ['--fetch-timeout', '0']);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--fetch-timeout takes at least 1 second/);
  }
  console.log('test-check-live: ok');
} finally {
  fs.rmSync(dist, { recursive: true, force: true });
}
