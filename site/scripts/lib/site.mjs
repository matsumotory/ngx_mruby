// Paths, constants and helpers shared by the generator and the checks of
// site/scripts (docs/proposals/site.md, 5.2 and step 1 of section 6).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// The address of the site. astro.config.mjs imports it as `site`, and the
// link check treats URLs on this origin as links into the built site.
export const SITE_URL = 'https://ngx.mruby.org';

// The version of the documentation that a build makes (docs/proposals/
// site.md, 3.4 and step 6 of section 6). By default, 3.x at unprefixed
// paths from docs/ of the repository that holds site/ (next). With
// NGX_MRUBY_SITE_VERSION=2, which scripts/build-v2.mjs sets, 2.x under /v2/
// from docs/ of the git work tree that NGX_MRUBY_SITE_REPO names (master,
// v2.x after the promotion of 5.2).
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
// index.mdx and ja/index.mdx (docs/proposals/site.md, 5.2), each at the
// folder of its route; .gitignore ignores everything else there.
export const contentRoot = path.join(siteDir, 'src', 'content', 'docs');
export const contentDir = contentRoot;
// The 2.x build has no home pages: docs/README.md is its index, /v2/.
export const HOME_PAGES = SITE_VERSION === 2 ? [] : ['index.mdx', 'ja/index.mdx'];
// The files, beside their MDX, that the home pages show: the components and
// the style of the home page, the perf report and the sample of V3Now and
// the example, the walkthrough of examples/start, the ledger of the uses
// that PlannedUseCases reads, and the scripts that make text of the page.
// The list is kept by hand: a new import or read of the home components
// adds its file here, and so does a new <Sample> of the MDX files. The
// last-updated date of a home page is
// the date of the last commit to its MDX or to one of these
// (homeLastCommitDate), so that a change of what the page shows moves it.
export const HOME_SOURCES = SITE_VERSION === 2 ? [] : [
  'site/src/components/HomeV3.astro',
  'site/src/components/HomeTitle.astro',
  'site/src/components/DocTitle.astro',
  'site/src/components/AgentFlow.astro',
  'site/src/components/ProjectBadges.astro',
  'site/src/components/SharedDictHome.astro',
  'site/src/components/V3Now.astro',
  'site/src/components/PlannedUseCases.astro',
  'site/src/components/Sample.astro',
  'site/scripts/lib/release-state.mjs',
  'site/scripts/lib/project-badges.mjs',
  'site/scripts/lib/perf-report.mjs',
  'site/scripts/lib/samples.mjs',
  'site/src/styles/home-v3.css',
  'site/src/data',
  'examples/start',
  'test/t/cases/agent_proxy.rb',
  'test/conf/conf.d/60-agent-proxy.conf',
  'test/html/agent_proxy_route.rb',
  'test/html/agent_proxy_route.expected',
  'test/t/cases/guides.rb',
  'test/conf/conf.d/78-guide-daily-quota.conf',
  'test/html/guide_daily_quota.rb',
  'test/html/guide_daily_quota.request',
  'test/html/guide_daily_quota.response',
  'docs/proposals/edge-control.md',
];
// The example of the section on the shared dictionary of the home pages
// (SharedDictHome.astro): the sample of "Count a daily limit across
// workers" in docs/guides/rate-limit.md, read with loadSample, and checked
// on the built pages by check-home.mjs.
export const HOME_SHARED_DICT_SAMPLE = {
  case: 'test/t/cases/guides.rb',
  conf: 'test/conf/conf.d/78-guide-daily-quota.conf',
  script: ['test/html/guide_daily_quota.rb'],
  request: 'test/html/guide_daily_quota.request',
  response: 'test/html/guide_daily_quota.response',
  compared: [],
};
// What the home page shows of that sample: the configuration and then the
// Ruby handler, as the guides show them, with the labels of their roles.
// The configuration leaves out what only the test needs: the listen line of
// the test port, and the path of the test's html directory, which becomes
// /etc/nginx/mruby/. check-home.mjs compares the blocks of the page with
// this text of the files.
export function homeSharedDictBlocks(sample) {
  const conf = sample.shown.find((item) => item.key === 'conf');
  const script = sample.shown.find((item) => item.key === 'script');
  const confText = conf.text
    .split('\n')
    .filter((line) => !/^\s*listen\s/.test(line))
    .join('\n')
    .replace(/\{\n\n/g, '{\n')
    .replaceAll('build/nginx/html/', '/etc/nginx/mruby/');
  return [
    { key: 'conf', file: conf.file, lang: conf.lang, text: confText, title: { en: 'nginx.conf', ja: 'nginx.conf' } },
    { key: 'script', file: script.file, lang: script.lang, text: script.text, title: { en: 'The access handler in Ruby', ja: 'Rubyのaccessハンドラ' } },
  ];
}
export const manifestFile = path.join(siteDir, 'generated', 'pages.json');
export const distDir = path.join(siteDir, 'dist');
// What scripts/build-v2.mjs leaves beside the 3.x build: the 2.x pages in
// dist/v2/ and the list of them, which scripts/check-v2.mjs reads.
export const V2_DIR = 'v2';
export const v2ManifestFile = path.join(siteDir, 'generated', 'pages-v2.json');

// The pages whose route is not the path of their source (the site map of
// docs/proposals/site.md, 3.2, and the four kinds of page of 3.1). The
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

// The Japanese pages (docs/proposals/site.md, 3.4, Q2 of section 7, step 5
// of section 6). Every page written by hand has a Japanese source:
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
// to come in step 5. /ja/ shows the English page with the notice of
// src/components/FallbackContentNotice.astro that the translation is not
// there yet.
// check-japanese.mjs fails on a page written by hand that is in neither list
// and has no Japanese source, and on a page of this list that has one, so
// that each pull request of step 5 removes the pages it translates.
// The handoff page stays in English with a notice: the owner's choice of
// 2026-10-29, Q2 in section 7 of docs/proposals/site.md.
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
  'guides/routing': 3,
  'guides/access-control': 4,
  'guides/rate-limit': 5,
  'guides/first-byte-deadline': 6,
  'guides/access-log': 7,
  'guides/subrequest': 8,
  'guides/upstream-headers': 9,
  'guides/pattern-matching': 10,
  'guides/body-json': 11,
  'guides/event-filter': 12,
  'guides/body-filter': 13,
  'guides/tcp': 14,
  'guides/mcp-gateway': 15,
  'guides/edge-control': 16,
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
// that Q5 of docs/proposals/site.md keeps, with its size in bytes and its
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
// `v2` is true: the checks of steps 1 to 5 read the 3.x pages of the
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
// under /ja/ with a notice (docs/proposals/site.md, 3.4).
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
