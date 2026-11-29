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
export function unreleasedNote(version, tags) {
  if (tags.includes(version)) return null;
  return { version, stable: newestStableTag(tags), prerelease: newestPrereleaseTag(tags.filter((t) => t.startsWith(`${version}-`))) };
}

export function releaseUrl(tag) {
  return `${GITHUB_URL}/releases/tag/${tag}`;
}
