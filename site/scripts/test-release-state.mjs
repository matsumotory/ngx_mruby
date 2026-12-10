import assert from 'node:assert/strict';
import { newestStableTag, summarizeReleases } from './lib/release-state.mjs';
import { githubStars, releaseBadge } from './lib/project-badges.mjs';
assert.deepEqual(summarizeReleases(['v2.9.0', 'v3.0.0', 'v2.11.0-rc.1', 'v2.10.0'], ['v2.9.0.md', 'v2.10.0.md', 'v2.10.1.md', 'v2.10.1.ja.md', 'v3.0.0.md', 'README.md'], 2), {latest_release_tag:'v2.10.0', unreleased_versions:['v2.10.1']});
assert.deepEqual(summarizeReleases(['v2.10.1', 'v2.10.0'], ['v2.10.1.md'], 2), {latest_release_tag:'v2.10.1', unreleased_versions:[]});
assert.throws(()=>summarizeReleases(['v2.11.0-rc.1'], [], 2), /No reachable stable/);
// The release badge of the home pages: the newest stable tag of any major.
assert.equal(newestStableTag(['v2.7.3', 'v2.10.0', 'v3.0.0-rc.1', 'v2.9.9', 'v1.20.2']), 'v2.10.0');
assert.equal(newestStableTag(['v2.7.3', 'v3.0.0', 'v3.0.0-rc.2']), 'v3.0.0');
assert.throws(() => newestStableTag(['v3.0.0-alpha.1', '']), /No stable release tag/);
const badge = releaseBadge('v2.7.3', 'en');
assert.equal(badge.width, 95);
assert.equal(badge.href, 'https://github.com/matsumotory/ngx_mruby/releases/tag/v2.7.3');
assert.match(badge.svg, /^<svg [^>]*width="95" height="20"/);
assert.equal(releaseBadge('v2.7.3', 'ja').alt, '最新のリリースはv2.7.3');
assert.equal(decodeURIComponent(badge.src.replace('data:image/svg+xml,', '')), badge.svg);
assert.throws(() => releaseBadge('v3.0.0-rc.1', 'en'), /not a stable release tag/);
// The star count of the header: none without the variables, a short count
// of at most four characters, and a failed build on a malformed value.
assert.equal(githubStars('en', {}), null);
for (const [count, short] of [['997', '997'], ['1000', '1K'], ['1234', '1.2K'], ['12345', '12K'], ['123456', '123K']]) assert.equal(githubStars('en', { NGX_MRUBY_SITE_STARS: count, NGX_MRUBY_SITE_STARS_DATE: '2026-11-01' }).short, short);
assert.equal(githubStars('ja', { NGX_MRUBY_SITE_STARS: '1234', NGX_MRUBY_SITE_STARS_DATE: '2026-11-01' }).label, '、2026年11月1日時点のスターは1,234件');
for (const env of [{ NGX_MRUBY_SITE_STARS: '997' }, { NGX_MRUBY_SITE_STARS: 'many', NGX_MRUBY_SITE_STARS_DATE: '2026-11-01' }, { NGX_MRUBY_SITE_STARS: '997', NGX_MRUBY_SITE_STARS_DATE: '11/01' }]) assert.throws(() => githubStars('en', env), /must be digits/);
console.log('test-release-state: numeric ordering, prerelease exclusion, localized-note exclusion, release advancement and missing-tag failure pass; the newest stable tag, the release badge and the star count pass');
// The pre-release of the status line: the newest pre-release above the
// newest stable release, in the order alpha, beta, rc, and none once the
// version has its stable release.
import { newestPrereleaseTag } from './lib/release-state.mjs';
assert.equal(newestPrereleaseTag(['v2.7.13', 'v3.0.0-alpha.1']), 'v3.0.0-alpha.1');
assert.equal(newestPrereleaseTag(['v2.7.13', 'v3.0.0-alpha.2', 'v3.0.0-alpha.10', 'v3.0.0-beta.1', 'v3.0.0-alpha.1']), 'v3.0.0-beta.1');
assert.equal(newestPrereleaseTag(['v3.0.0-rc.1', 'v3.0.0-beta.3', 'v2.7.13']), 'v3.0.0-rc.1');
assert.equal(newestPrereleaseTag(['v2.7.13', 'v3.0.0-alpha.2', 'v3.0.0-alpha.10']), 'v3.0.0-alpha.10');
assert.equal(newestPrereleaseTag(['v2.7.13', 'v3.0.0', 'v3.0.0-rc.2']), null);
assert.equal(newestPrereleaseTag(['v2.7.13', 'v2.7.0-rc.1']), null);
assert.equal(newestPrereleaseTag(['v2.7.13']), null);
assert.equal(newestPrereleaseTag(['v3.0.0', 'v3.1.0-alpha.1']), 'v3.1.0-alpha.1');
// The banner of the release notes of a version without a tag: only on the
// page of such a version, with the newest pre-release of that version only.
import { newestFirst, noteVersion, unreleasedNote } from './lib/release-notes.mjs';
assert.equal(noteVersion('releases/v2.7.16'), 'v2.7.16');
assert.equal(noteVersion('ja/releases/v3.0.0'), 'v3.0.0');
for (const route of ['releases', 'ja/releases', 'releases/migration', 'guides/releases/v2.7.16', 'releases/v2.7.16/more', 'releases/v3.0.0-alpha.3', '404']) assert.equal(noteVersion(route), null);
const tags = ['v2.7.9', 'v2.7.15', 'v2.7.10', 'v3.0.0-alpha.2', 'v3.0.0-alpha.10', 'v3.0.0-alpha.3'];
assert.equal(unreleasedNote('v2.7.15', tags), null);
assert.deepEqual(unreleasedNote('v2.7.16', tags), { version: 'v2.7.16', stable: 'v2.7.15', prerelease: null });
// A version of the notes below a tagged stable release of the same X.Y has
// no tag: the tags are incomplete, and the build stops. The next patch
// release, another X.Y and a version with pre-releases only do not stop it.
assert.throws(() => unreleasedNote('v2.7.1', tags), /v2\.7\.1 have no git tag, but v2\.7\.15 .*fetch all the tags before building/);
assert.throws(() => unreleasedNote('v2.7.14', ['v2.7.15', 'v3.0.0-alpha.3']), /fetch all the tags before building .*if the version was renamed, merge master into next/);
assert.throws(() => unreleasedNote('v3.0.0', [...tags, 'v3.0.1']), /v3\.0\.0 have no git tag, but v3\.0\.1 /);
assert.deepEqual(unreleasedNote('v2.6.9', tags), { version: 'v2.6.9', stable: 'v2.7.15', prerelease: null });
assert.deepEqual(unreleasedNote('v2.7.16', [...tags, 'v2.70.0', 'v2.7.17-rc.1']), { version: 'v2.7.16', stable: 'v2.70.0', prerelease: null });
assert.deepEqual(unreleasedNote('v3.0.0', tags), { version: 'v3.0.0', stable: 'v2.7.15', prerelease: 'v3.0.0-alpha.10' });
assert.deepEqual(unreleasedNote('v3.0.0', [...tags, 'v3.0.0-rc.1', 'v3.1.0-alpha.1']), { version: 'v3.0.0', stable: 'v2.7.15', prerelease: 'v3.0.0-rc.1' });
assert.equal(unreleasedNote('v3.0.0', [...tags, 'v3.0.0']), null);
assert.throws(() => unreleasedNote('v2.7.16', ['']), /No stable release tag/);
assert.deepEqual(['v2.7.2', 'v2.7.16', 'v2.10.0', 'v3.0.0', 'v2.7.10', 'v2.7.1'].sort(newestFirst), ['v3.0.0', 'v2.10.0', 'v2.7.16', 'v2.7.10', 'v2.7.2', 'v2.7.1']);
console.log('test-release-state: the banner of the release notes without a tag, and the order of the versions, pass');
// The perf report of the home pages.
import { HOME_PERF_REPORT, parsePerfReport, measuredMonth } from './lib/perf-report.mjs';
import fs from 'node:fs';
const report = parsePerfReport(fs.readFileSync(new URL(`../src/data/${HOME_PERF_REPORT}`, import.meta.url), 'utf8'));
assert.equal(report.number, 978);
assert.equal(report.base.tag, 'v2.7.20');
assert.equal(report.head.tag, 'v3.0.0-rc.1');
assert.equal(report.head.commit, '23c19fb0e');
assert.equal(report.n, 20000);
assert.equal(report.warmup, 2000);
assert.equal(report.rows.length, 16);
// The scenarios that the base cannot run (n/a) have no numbers and no row.
assert.equal(report.rows.some((r) => /^(dict|peer_hook|first_byte|json_read|event)_|^reference_stream/.test(r.scenario)), false);
assert.deepEqual(report.units, ['stream_sleep']);
assert.deepEqual(report.rows.find((r) => r.scenario === 'headers'), { scenario: 'headers', base: 36639, head: 30245, change: '-17.45%', noGcBase: 34668, noGcHead: 24916, judgedBase: 33918, judgedHead: 24916, judgedChange: '-26.54%', result: 'ok' });
assert.equal(report.rows.filter((r) => r.head < r.base).length, 15);
// The two rows at FAIL on the judged column, accepted for this comparison
// on 2026-12-10 ("Decisions" in docs/HANDOFF.md, as the report says).
assert.deepEqual(report.rows.filter((r) => r.result === 'FAIL').map((r) => r.scenario), ['sleep', 'stream_sleep']);
assert.equal(measuredMonth(report, 'en'), 'December 2026');
assert.equal(measuredMonth(report, 'ja'), '2026年12月');
assert.throws(() => parsePerfReport('# source: https://example.com/\n'), /no "# measured:" line|not a pull request/);
console.log('test-release-state: the newest pre-release above the newest stable release, and the perf report of the home pages, pass');

// No stale v2-as-current notice once v3.0.0 exists; maintenance snapshots
// remain distinct from releases in the Markdown and llms exports.
import { documentationNotice } from './lib/llms.mjs';
assert.match(documentationNotice('3.x', 'en', true), /v3 is in development.*stable release is v2.*https:\/\/ngx\.mruby\.org\/v2\//);
assert.match(documentationNotice('3.x', 'ja', true), /v3系は開発中.*v2系.*\/v2\/ja\//);
assert.doesNotMatch(documentationNotice('3.x', 'en', false), /stable release is v2/);
assert.doesNotMatch(documentationNotice('3.x', 'ja', false), /安定版はv2/);
assert.match(documentationNotice('2.x', 'en', false), /maintenance branch.*unreleased/);
assert.match(documentationNotice('2.x', 'ja', false), /保守ブランチ.*未リリース/);
console.log('test-release-state: machine documentation notices distinguish development, stable promotion and maintenance snapshots');
