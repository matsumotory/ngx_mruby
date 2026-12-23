// Paths, constants and helpers shared by the generator and the checks of
// site/scripts (site/README.md, "Repository layout and the generator").
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// The address of the site. astro.config.mjs imports it as `site`, and the
// link check treats URLs on this origin as links into the built site.
export const SITE_URL = 'https://ngx.mruby.org';

// The version of the documentation that a build makes (site/README.md,
// "Versions and languages"). By default, 3.x at unprefixed
// paths from docs/ of the repository that holds site/ (next). With
// NGX_MRUBY_SITE_VERSION=2, which scripts/build-v2.mjs sets, 2.x under /v2/
// from docs/ of the git work tree that NGX_MRUBY_SITE_REPO names (master,
// v2.x after the promotion of "Repository layout and the generator" in site/README.md).
export const SITE_VERSION = process.env.NGX_MRUBY_SITE_VERSION === '2' ? 2 : 3;
// The path prefix of the pages of this build: '' for 3.x, '/v2' for 2.x.
export const BASE = SITE_VERSION === 2 ? '/v2' : '';

// Links to files of the repository that the site does not render go to
// GitHub, on the branch that the pages are built from.
export const GITHUB_URL = 'https://github.com/matsumotory/ngx_mruby';
export const GITHUB_REF = SITE_VERSION === 2 ? 'master' : 'next';

export const siteDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const repoDir = SITE_VERSION === 2 && process.env.NGX_MRUBY_SITE_REPO ? path.resolve(process.env.NGX_MRUBY_SITE_REPO) : path.resolve(siteDir, '..');
// Where scripts/sync-docs.mjs writes the pages and the list of them. The
// pages go into the site's content collection folder beside the committed home pages
// index.mdx and ja/index.mdx (site/README.md, "Repository layout and the generator"), each at the
// folder of its route; .gitignore ignores everything else there.
export const contentRoot = path.join(siteDir, 'src', 'content', 'docs');
export const contentDir = contentRoot;
// The 2.x build has no home pages: docs/README.md is its index, /v2/.
export const HOME_PAGES = SITE_VERSION === 2 ? [] : ['index.mdx', 'ja/index.mdx'];
// Homepage rendering and release metadata dependencies. A commit to one of
// these sources advances the homepage's last-updated date.
export const HOME_SOURCES = SITE_VERSION === 2 ? [] : [
  'site/src/components/HomeV3.astro',
  'site/src/components/HomeTitle.astro',
  'site/src/components/ProjectBadges.astro',
  'site/scripts/lib/release-state.mjs',
  'site/scripts/lib/project-badges.mjs',
  'site/src/styles/home-v3.css',
];
export const manifestFile = path.join(siteDir, 'generated', 'pages.json');
export const distDir = path.join(siteDir, 'dist');
// What scripts/build-v2.mjs leaves beside the 3.x build: the 2.x pages in
// dist/v2/ and the list of them, which scripts/check-v2.mjs reads.
export const V2_DIR = 'v2';
export const v2ManifestFile = path.join(siteDir, 'generated', 'pages-v2.json');

// The pages whose route is not the path of their source (site/README.md,
// "Kinds of page and routes"). The
// files stay where GitHub and the 2.x branch have them, and the page moves
// on the site. A source outside docs/ is rendered only when it is listed
// here: the README of examples/start/, which readers on GitHub read beside
// the files of the example, and SECURITY.md and CONTRIBUTING.md, which
// GitHub shows from the top of the repository. A Japanese page (docs/ja/<path>) takes the
// route of its English page under /ja/.
export const SOURCE_ROUTES = {
  'examples/start/README.md': 'start',
  'SECURITY.md': 'security',
  'CONTRIBUTING.md': 'contributing',
  'docs/install/README.md': 'guides/install',
  'docs/use_case/README.md': 'guides/use-cases',
  'docs/directives/README.md': 'reference/directives',
  'docs/class_and_method/README.md': 'reference/ruby',
  'docs/migration/README.md': 'releases/migration',
  'docs/test/README.md': 'contributing/test',
  'docs/DEVELOPMENT.md': 'contributing/development',
  'docs/HANDOFF.md': 'contributing/handoff',
};

// The Japanese pages (site/README.md, "Versions and languages"). Every page written by hand has a Japanese source:
// docs/ja/<path>.md for docs/<path>.md, docs/<path>.ja.md for the release
// notes, and docs/ja/<route>/README.md for the pages from outside docs/
// (docs/ja/start/README.md for examples/start/README.md,
// docs/ja/security/README.md for SECURITY.md, docs/ja/contributing/README.md
// for CONTRIBUTING.md). The Japanese page takes the route of its English page
// under /ja/.
//
// GENERATED_REFERENCE: the reference that Pillar F of the v3 plan generates
// from src/ (the directives from the ngx_command_t tables, the Ruby classes
// and methods with YARD). A translation would be out of date after each
// generation, so these pages have no Japanese source: /ja/ shows the English
// page with the notice of src/components/FallbackContentNotice.astro.
export const GENERATED_REFERENCE = ['reference/directives', 'reference/ruby'];
// NOT_TRANSLATED_YET: the pages written by hand whose translation is still
// to come. /ja/ shows the English page with the notice of
// src/components/FallbackContentNotice.astro that the translation is not
// there yet.
// check-japanese.mjs fails on a page written by hand that is in neither list
// and has no Japanese source, and on a page of this list that has one, so
// that a pull request that translates a page removes it from the list.
// The handoff page stays in English with a notice: "Versions and languages" in
// site/README.md, decided on 2026-10-29.
export const NOT_TRANSLATED_YET = ['contributing/handoff'];

// The pages of a list that are English fallback pages under /ja/ (those of
// GENERATED_REFERENCE and NOT_TRANSLATED_YET): check-japanese-lines checks
// only their notice, as for the notice pages of a full run.
export function japaneseNoticePages(pages) {
  const fallback = new Set([...GENERATED_REFERENCE, ...NOT_TRANSLATED_YET].map((route) => `/ja/${route}/`));
  return pages.filter((page) => fallback.has(page));
}

// The place of a page in its group of the sidebar (src/own/sidebar.mjs), by
// route without the /ja/ prefix, the same in both languages. The other pages
// of a group follow, in the order of their routes, and after them the
// release notes, from the newest version to the oldest.
// The guides take the order of the first links to them in the documentation
// index, docs/README.md, which presents them by reader task: install, the
// working guides, then the unverified design and the planned uses. The use
// cases of 2.x, which the index does not link, come last. check-v2.mjs
// compares this order with the links of the built index: a guide added to
// docs/README.md gets its place here.
export const SIDEBAR_ORDER = {
  'guides/install': 1,
  'guides/agent-proxy': 2,
  'guides/proxy-examples': 3,
  'guides/event-filter': 4,
  'guides/observability': 5,
  'guides/access-control': 6,
  'guides/rate-limit': 7,
  'guides/signed-agents': 8,
  'guides/tcp': 9,
  'guides/certificate-lookup': 10,
  'guides/routing': 11,
  'guides/pattern-matching': 12,
  'guides/upstream-headers': 13,
  'guides/body-json': 14,
  'guides/access-log': 15,
  'guides/first-byte-deadline': 16,
  'guides/subrequest': 17,
  'guides/http-api': 18,
  'guides/event-guardrail': 19,
  'guides/body-filter': 20,
  'guides/body-reader': 21,
  'guides/mcp-gateway': 22,
  'guides/mcp-tool-authorization': 23,
  'guides/mcp-tool-profiles': 24,
  'guides/verify-tokens': 25,
  'guides/edge-control': 26,
  'guides/use-cases': 99,
  'reference/directives': 1,
  'reference/ruby': 2,
  releases: 1,
  'releases/migration': 2,
  concepts: 1,
  security: 1,
  contributing: 1,
  'concepts/request-phases': 2,
  'concepts/filters': 3,
  'concepts/async': 4,
  'concepts/lifetimes': 5,
};

// Options of the checks: --dist DIR (the built site, default site/dist),
// --repo DIR (the git repository of the sources, default the parent of
// site/) and --manifest FILE (default site/generated/pages.json). They let a
// check run on a copy of the built site, such as one with a planted fault.
export function checkOptions(argv = process.argv.slice(2)) {
  const options = { dist: distDir, repo: repoDir, manifest: manifestFile };
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i].replace(/^--/, '');
    if (!argv[i].startsWith('--') || !(name in options) || i + 1 >= argv.length) {
      usage(`unknown argument ${argv[i]}`);
    }
    options[name] = path.resolve(argv[++i]);
  }
  if (!fs.existsSync(path.join(options.dist, 'index.html'))) {
    usage(`${options.dist} has no index.html: run npm run build first`);
  }
  if (!fs.existsSync(options.manifest)) {
    usage(`${options.manifest} is missing: run npm run build first`);
  }
  return options;
}

function usage(message) {
  const me = path.basename(process.argv[1]);
  console.error(`${me}: ${message}`);
  console.error(`usage: node scripts/${me} [--dist DIR] [--repo DIR] [--manifest FILE]`);
  process.exit(2);
}

// The pages that scripts/sync-docs.mjs wrote: [{ source, lang, route, title,
// lastUpdated }], with routes like '' (the home page), 'install' and
// 'ja/releases/v3.0.0'.
export function loadManifest(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// Files of public/ that the site serves unchanged at the URL they had on
// the old site, and that are not pages: the Google site verification file
// that site/README.md ("Deployment and previews") keeps, with its size in bytes and its
// SHA-256, those of the copy on the gh-pages branch. check-deploy.mjs
// checks them; htmlFiles leaves them out, so that the checks of pages do
// not take them for pages.
export const VERBATIM_FILES = [
  {
    file: 'googleba3435e4002729b6.html',
    bytes: 54,
    sha256: '1e10ca6b5856c96f4a15c00ee5a7b50a530f19231dca2e0aa307063276140f6d',
  },
];

// The HTML files of the built site, as paths relative to it, without the
// files of VERBATIM_FILES. The 2.x pages of dist/v2/ are left out unless
// `v2` is true: the other checks read the 3.x pages of the
// manifest, and scripts/check-v2.mjs and check-built-links.mjs read the
// 2.x pages.
export function htmlFiles(dist, { v2 = false } = {}) {
  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory() && !v2 && dir === dist && entry.name === V2_DIR) continue;
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.html')) files.push(path.relative(dist, full).split(path.sep).join('/'));
    }
  };
  walk(dist);
  const verbatim = new Set(VERBATIM_FILES.map((v) => v.file));
  return files.filter((f) => !verbatim.has(f)).sort();
}

// The route of a built page ('install/index.html' -> 'install'), or null for
// a file that is not the index of a route (404.html).
export function routeOfFile(file) {
  if (file === 'index.html') return '';
  return file.endsWith('/index.html') ? file.slice(0, -'/index.html'.length) : null;
}

export function fileOfRoute(route) {
  return route === '' ? 'index.html' : `${route}/index.html`;
}

// The page of the manifest that a built route shows. A route under ja/ that
// has no Japanese source uses the site's fallback route: the English page shown
// under /ja/ with a notice (site/README.md, "Versions and languages").
export function pageOfRoute(pages, route) {
  const page = pages.find((p) => p.route === route);
  if (page) return { page, fallback: false };
  if (route === 'ja' || route.startsWith('ja/')) {
    const english = pages.find((p) => p.lang === 'en' && p.route === route.slice(3));
    if (english) return { page: english, fallback: true };
  }
  return { page: undefined, fallback: false };
}

// The date of the last commit that changed a file, as YYYY-MM-DD (the
// committer date), or '' when no commit changed it.
export function lastCommitDate(repo, file) {
  return execFileSync('git', ['-C', repo, 'log', '-1', '--format=%cs', '--', file], { encoding: 'utf8' }).trim();
}

// The last-updated date of a home page: the last commit to its MDX (a path
// relative to the repository) or to one of HOME_SOURCES.
export function homeLastCommitDate(repo, source) {
  return execFileSync('git', ['-C', repo, 'log', '-1', '--format=%cs', '--', source, ...HOME_SOURCES], { encoding: 'utf8' }).trim();
}

export function isShallow(repo) {
  return execFileSync('git', ['-C', repo, 'rev-parse', '--is-shallow-repository'], { encoding: 'utf8' }).trim() !== 'false';
}

// Prints the problems and the summary of a check, and exits with 1 when
// there is a problem.
export function finish(name, problems, summary) {
  for (const problem of problems) console.log(problem);
  if (problems.length > 0) {
    console.log(`${name}: ${problems.length} problem(s); ${summary}`);
    process.exit(1);
  }
  console.log(`${name}: ok; ${summary}`);
}
