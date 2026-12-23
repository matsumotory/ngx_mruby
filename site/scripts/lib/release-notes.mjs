// The pages of the release notes (/releases/vX.Y.Z/ and their Japanese
// pages): their order in the sidebar, and the version that a page
// documents before its tag exists. This file is apart from
// release-state.mjs because a change of that file moves the last-updated
// date of the home pages (HOME_SOURCES in site.mjs).
import { execFileSync } from 'node:child_process';
import { newestPrereleaseTag, newestStableTag } from './release-state.mjs';
import { GITHUB_URL } from './site.mjs';

// The version of the release notes page of a route ('releases/v2.7.16' or
// 'ja/releases/v2.7.16' gives 'v2.7.16'), or null for any other page.
export function noteVersion(route) {
  return /^(?:ja\/)?releases\/(v\d+\.\d+\.\d+)$/.exec(route)?.[1] ?? null;
}

// Compares two versions 'vX.Y.Z' as numbers, for a sort from the newest to
// the oldest.
export function newestFirst(a, b) {
  const [x, y] = [a, b].map((v) => v.slice(1).split('.').map(Number));
  return y[0] - x[0] || y[1] - x[1] || y[2] - x[2];
}

// Every tag of the repository, not only those merged into HEAD, because a
// 2.x release is tagged on master before master is merged into next.
export function repoTags(repo) {
  return execFileSync('git', ['-C', repo, 'tag', '--list', 'v*'], { encoding: 'utf8' }).trim().split('\n');
}

// What the page of the release notes of `version` says while the version
// has no tag: the newest stable release and the newest pre-release of that
// version (null when it has none). null when the tag exists.
//
// A version without a tag that is older than a tagged stable release of the
// same X.Y is not a version to come: the repository lacks tags, or the file
// of the notes is a leftover, such as one that master has renamed. It stops
// the build, because the page of every such version would say that it is
// not released.
export function unreleasedNote(version, tags) {
  if (tags.includes(version)) return null;
  const line = `${version.split('.').slice(0, 2).join('.')}.`;
  const newer = tags.filter((t) => /^v\d+\.\d+\.\d+$/.test(t) && t.startsWith(line) && newestFirst(t, version) < 0).sort(newestFirst)[0];
  if (newer) throw new Error(`The release notes of ${version} have no git tag, but ${newer} of the same line has one; fetch all the tags before building (git fetch --tags); if the version was renamed, merge master into next; otherwise remove the notes of a version that was not released`);
  return { version, stable: newestStableTag(tags), prerelease: newestPrereleaseTag(tags.filter((t) => t.startsWith(`${version}-`))) };
}

// Whether the request of a page of the release notes asks to move to the
// version of that page (page-actions.mjs): the newest stable release, v3.0.0
// until it has its tag, and the guide for the move to v3. Every other page
// asks for a newer version, because a release that a newer one replaced can
// have a published vulnerability. `tags` are those of the lines that the
// documentation covers.
export function namesMoveTarget(route, tags) {
  if (/^(ja\/)?releases\/migration$/.test(route)) return true;
  const version = noteVersion(route);
  return version !== null && (version === newestStableTag(tags) || (version === 'v3.0.0' && !tags.includes(version)));
}

export function releaseUrl(tag) {
  return `${GITHUB_URL}/releases/tag/${tag}`;
}
