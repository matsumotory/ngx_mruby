// Stable release tags and release-note filenames are the existing version sources.
// Read only tags reachable from this documentation tree; do not call the network.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
export function summarizeReleases(reachableTags, filenames, major) {
  const pattern = new RegExp(`^v${major}\\.\\d+\\.\\d+$`);
  const tags = reachableTags.filter(t => pattern.test(t));
  if (!tags.length) throw new Error(`No reachable stable v${major} release tag; fetch full history and tags before building`);
  const numbers = v => v.replace(/^v/, '').split('.').map(Number);
  const after = (a,b) => { const x=numbers(a), y=numbers(b); for(let i=0;i<3;i++) if(x[i]!==y[i]) return x[i]>y[i]; return false; };
  tags.sort((a,b) => after(a,b) ? -1 : after(b,a) ? 1 : 0);
  const latest = tags[0];
  const unreleased = filenames.filter(f => f.endsWith('.md')).map(f => f.slice(0,-3)).filter(v => pattern.test(v) && after(v, latest)).sort((a,b) => after(a,b) ? 1 : -1);
  return { latest_release_tag: latest, unreleased_versions: unreleased };
}

export function releaseState(repo, major) {
  const git = (...args) => execFileSync('git', ['-C', repo, ...args], {encoding:'utf8'}).trim();
  const state = summarizeReleases(git('tag', '--merged', 'HEAD', '--list', `v${major}.*`).split('\n'), fs.readdirSync(path.join(repo, 'docs/releases')), major);
  return { ...state, latest_release_revision: git('rev-parse', `${state.latest_release_tag}^{commit}`) };
}

// The newest stable release of the project (vX.Y.Z of any major), for the
// banner of a version without a tag on the pages of the release notes
// (release-notes.mjs; site/README.md, "Versions and languages"). It reads
// every tag of the repository, not only those merged into HEAD, because a
// 2.x release is tagged on master before master is merged into next.
export function newestStableTag(tags) {
  const stable = tags.filter(t => /^v\d+\.\d+\.\d+$/.test(t));
  if (!stable.length) throw new Error('No stable release tag; fetch the tags before building');
  const numbers = v => v.replace(/^v/, '').split('.').map(Number);
  return stable.reduce((best, t) => { const x = numbers(t), y = numbers(best); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i] ? t : best; return best; });
}
export function latestReleaseTag(repo) {
  return newestStableTag(execFileSync('git', ['-C', repo, 'tag', '--list', 'v*'], { encoding: 'utf8' }).trim().split('\n'));
}

// The newest pre-release (vX.Y.Z-alpha.N, -beta.N or -rc.N) of a version
// that has no stable release yet and is newer than the newest stable
// release, for the status line of the home pages, which offers it to try
// beside the stable release. null when there is none, as after the stable
// release of that version.
const PRERELEASE = /^v(\d+)\.(\d+)\.(\d+)-(alpha|beta|rc)\.(\d+)$/;
const STAGES = ['alpha', 'beta', 'rc'];
export function newestPrereleaseTag(tags) {
  const key = (t) => { const m = PRERELEASE.exec(t); return [Number(m[1]), Number(m[2]), Number(m[3]), STAGES.indexOf(m[4]), Number(m[5])]; };
  const newer = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] > b[i]; return false; };
  const pre = tags.filter((t) => PRERELEASE.test(t));
  if (!pre.length) return null;
  const newest = pre.reduce((best, t) => (newer(key(t), key(best)) ? t : best));
  const stable = tags.filter((t) => /^v\d+\.\d+\.\d+$/.test(t));
  if (stable.length) {
    const s = newestStableTag(stable).replace(/^v/, '').split('.').map(Number);
    // Only a pre-release of a version above the newest stable one: a
    // stable release of the same version replaces its pre-releases.
    if (!newer(key(newest).slice(0, 3), s)) return null;
  }
  return newest;
}
export function latestPrereleaseTag(repo) {
  return newestPrereleaseTag(execFileSync('git', ['-C', repo, 'tag', '--list', 'v*'], { encoding: 'utf8' }).trim().split('\n'));
}

// The versions that the commands of the guides and the examples install:
// an image tag (3.0.0-rc.1-nginx1.31.11), a tag of git clone --branch, of
// git checkout or git switch, of gh release download or of --source-ref, the
// URL of a release asset or of a tag archive (.tar.gz or .zip), and the name
// of a source tarball. A sentence about an earlier version, or a link to its
// tag, is none of these forms.
//
// Not read, so that no sentence is taken for a command: a command on two
// lines; a tag after an option of git checkout or git switch that takes a
// value, other than -b, -B and -c (and -C <dir> of git itself); and a tag of
// gh release download after |, ;, & or a backquote.
const VERSION = String.raw`(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)\.\d+)?)`;
const COMMAND_VERSIONS = [
  String.raw`${VERSION}-nginx\d`,
  String.raw`(?:--branch[ =]|\s-b )["']?v${VERSION}`,
  String.raw`git (?:-C [^\s\x60]+ )?(?:checkout|switch)(?: (?:-[bBc] [^\s\x60-][^\s\x60]*|-[^\s\x60]+))* ["']?(?:(?:refs/)?tags/)?v${VERSION}`,
  String.raw`gh release download\b[^|;&\x60]*?\s["']?v${VERSION}`,
  String.raw`--source-ref[ =]["']?refs/tags/v${VERSION}`,
  String.raw`/archive/(?:refs/tags/)?v${VERSION}\.(?:tar\.gz|zip)`,
  String.raw`releases/download/v${VERSION}`,
  String.raw`ngx_mruby-${VERSION}`,
].map((source) => new RegExp(source, 'g'));
const versionKey = (v) => {
  const [, major, minor, patch, stage, n] = /^v?(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?$/.exec(v);
  return [Number(major), Number(minor), Number(patch), stage ? STAGES.indexOf(stage) : STAGES.length, Number(n ?? 0)];
};
const olderThan = (a, b) => {
  const x = versionKey(a), y = versionKey(b);
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] < y[i];
  return false;
};

// The tag of a major version that the commands are compared with: the newest
// stable release, or, while the major has none, the newest pre-release. A
// pre-release tagged after a stable release does not replace it.
export function guideTagOfMajor(tags, major) {
  const own = tags.filter((t) => new RegExp(`^v${major}\\.\\d+\\.\\d+(-(alpha|beta|rc)\\.\\d+)?$`).test(t));
  if (!own.length) throw new Error(`No v${major} release tag; fetch the tags before checking`);
  const stable = own.filter((t) => !t.includes('-'));
  return (stable.length ? stable : own).reduce((best, t) => (olderThan(best, t) ? t : best));
}

// The lines of a text whose command installs a version of the major of
// `newest` that is older than `newest`. The check cannot tell that a newer
// version exists: a command that names a version without a tag, the one that
// is about to be released or one that never is, passes.
export function outdatedCommandVersions(text, newest) {
  const major = versionKey(newest)[0];
  const found = [];
  text.split('\n').forEach((line, i) => {
    for (const pattern of COMMAND_VERSIONS) {
      for (const [, version] of line.matchAll(pattern)) {
        if (versionKey(version)[0] === major && olderThan(version, newest)) found.push({ line: i + 1, version });
      }
    }
  });
  return found;
}
