import assert from 'node:assert/strict';
import { newestStableTag, summarizeReleases } from './lib/release-state.mjs';
import { githubStars, releaseBadge } from './lib/project-badges.mjs';
assert.deepEqual(summarizeReleases(['v2.9.0', 'v3.0.0', 'v2.11.0-rc.1', 'v2.10.0'], ['v2.9.0.md', 'v2.10.0.md', 'v2.10.1.md', 'v2.10.1.ja.md', 'v3.0.0.md', 'README.md'], 2), {latest_release_tag:'v2.10.0', unreleased_versions:['v2.10.1']});
assert.deepEqual(summarizeReleases(['v2.10.1', 'v2.10.0'], ['v2.10.1.md'], 2), {latest_release_tag:'v2.10.1', unreleased_versions:[]});
assert.throws(()=>summarizeReleases(['v2.11.0-rc.1'], [], 2), /No reachable stable/);
// newestStableTag: the newest stable tag of any major.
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
import { namesMoveTarget, newestFirst, noteVersion, unreleasedNote } from './lib/release-notes.mjs';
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
// The release notes whose request says "this version": they move with the tags.
const targets = (list) => ['releases', 'releases/migration', 'ja/releases/migration', 'releases/v2.7.10', 'releases/v2.7.15', 'ja/releases/v2.7.15', 'releases/v2.7.16', 'releases/v3.0.0', 'ja/releases/v3.0.0', 'releases/v3.0.1'].filter((route) => namesMoveTarget(route, list));
const guides = ['releases/migration', 'ja/releases/migration'];
assert.deepEqual(targets(tags), [...guides, 'releases/v2.7.15', 'ja/releases/v2.7.15', 'releases/v3.0.0', 'ja/releases/v3.0.0']);
assert.deepEqual(targets([...tags, 'v2.7.16']), [...guides, 'releases/v2.7.16', 'releases/v3.0.0', 'ja/releases/v3.0.0']);
assert.deepEqual(targets([...tags, 'v3.0.0']), [...guides, 'releases/v3.0.0', 'ja/releases/v3.0.0']);
assert.deepEqual(targets([...tags, 'v3.0.0', 'v3.0.1']), [...guides, 'releases/v3.0.1']);
console.log('test-release-state: the banner of the release notes without a tag, the order of the versions, and the notes that ask to move to their version, pass');
console.log('test-release-state: the newest pre-release above the newest stable release passes');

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

// The versions that the commands of the guides and the examples install.
import { guideTagOfMajor, outdatedCommandVersions } from './lib/release-state.mjs';
const releases = ['v2.8.2', 'v3.0.0-alpha.10', 'v3.0.0-rc.1', 'v3.0.0-rc.4', 'v3.0.0-beta.1', '4.1.1'];
assert.equal(guideTagOfMajor(releases, 3), 'v3.0.0-rc.4');
assert.equal(guideTagOfMajor([...releases, 'v3.0.0'], 3), 'v3.0.0');
// A pre-release after a stable release does not replace it.
assert.equal(guideTagOfMajor([...releases, 'v3.0.0', 'v3.0.1-rc.1', 'v3.1.0-alpha.1'], 3), 'v3.0.0');
assert.equal(guideTagOfMajor([...releases, 'v3.0.0', 'v3.0.1'], 3), 'v3.0.1');
assert.throws(() => guideTagOfMajor(['v2.8.2'], 3), /No v3 release tag/);
const commands = [
  '  ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.1-nginx1.31.11',
  'git clone --branch v3.0.0-beta.1 https://github.com/matsumotory/ngx_mruby.git',
  'gh attestation verify oci://x --source-ref refs/tags/v3.0.0-rc.3',
  'tar -xzf ngx_mruby-3.0.0-alpha.5.tar.gz',
  'gh release download v3.0.0-rc.2 -R matsumotory/ngx_mruby',
].join('\n');
assert.deepEqual(outdatedCommandVersions(commands, 'v3.0.0-rc.4').map((f) => f.version), ['3.0.0-rc.1', '3.0.0-beta.1', '3.0.0-rc.3', '3.0.0-alpha.5', '3.0.0-rc.2']);
// The newest release, a version about to be released, another major and a
// sentence about an earlier version are not findings.
for (const line of ['ngx_mruby:3.0.0-rc.4-nginx1.31.11', 'ngx_mruby-3.0.0.tar.gz', 'git clone --branch v2.8.2 x', 'since v3.0.0-rc.1.', 'releases after `v3.0.0-alpha.5` publish images']) {
  assert.deepEqual(outdatedCommandVersions(line, 'v3.0.0-rc.4'), [], line);
}
// Quoted tags, git checkout and git switch, the options of gh release
// download before the tag, and a tag archive whatever fetches it.
for (const line of [
  'git clone --branch "v3.0.0-rc.1" x',
  "git clone -b 'v3.0.0-rc.1' x",
  'git clone --branch="v3.0.0-rc.1" x',
  'git checkout v3.0.0-rc.1',
  'git checkout -q "tags/v3.0.0-rc.1"',
  'gh release download -R matsumotory/ngx_mruby v3.0.0-rc.1',
  "gh release download --repo matsumotory/ngx_mruby -p 'ngx_mruby-*.tar.gz' v3.0.0-rc.1",
  "gh attestation verify x --source-ref 'refs/tags/v3.0.0-rc.1'",
  'curl -LO https://github.com/matsumotory/ngx_mruby/archive/refs/tags/v3.0.0-rc.1.tar.gz',
  'ADD https://github.com/matsumotory/ngx_mruby/archive/refs/tags/v3.0.0-rc.1.tar.gz /src/',
  'wget https://github.com/matsumotory/ngx_mruby/archive/v3.0.0-rc.1.tar.gz',
  'https://github.com/matsumotory/ngx_mruby/archive/refs/tags/v3.0.0-rc.1.zip',
  'git checkout -b my-branch v3.0.0-rc.1',
  'git checkout -B v3-fix v3.0.0-rc.1',
  'git checkout refs/tags/v3.0.0-rc.1',
  'git switch --detach v3.0.0-rc.1',
  'git switch -c my-branch v3.0.0-rc.1',
  'git -C ngx_mruby checkout v3.0.0-rc.1',
  'Run `git checkout v3.0.0-rc.1`.',
]) {
  assert.deepEqual(outdatedCommandVersions(line, 'v3.0.0-rc.4').map((f) => f.version), ['3.0.0-rc.1'], line);
}
// A link to the tag of an earlier version, and a version without a tag that
// is newer than the newest one (the check cannot find it), pass.
for (const line of [
  '[the source](https://github.com/matsumotory/ngx_mruby/tree/refs/tags/v3.0.0-rc.1) of that version',
  '`refs/tags/v3.0.0-rc.1` had no such check',
  'gh release download v3.0.0 -R matsumotory/ngx_mruby',
  '`gh release download` gets the tarball of the releases since v3.0.0-alpha.6.',
  '`git checkout` of a commit after v3.0.0-rc.1',
  'git checkout -b my-branch origin/next since v3.0.0-rc.1',
  'git switch next, which is newer than v3.0.0-rc.1',
]) {
  assert.deepEqual(outdatedCommandVersions(line, 'v3.0.0-rc.4'), [], line);
}
console.log('test-release-state: the commands that install a release older than the newest one are found');
