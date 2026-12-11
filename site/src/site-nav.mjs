// The links of the header, the menu and the footer (site/README.md,
// "Kinds of page and routes", and site/DESIGN.md, "Components and
// interactions"), in one place. sectionLinks gives the five section links
// of the site: the menu lists all five, and the header the first three
// (Docs, Model API relay and Releases; Header.astro). The version link of the footer leads to the index of the other
// version (site/README.md, "Versions and languages"): from
// a v3 page to /v2/, from a v2 page to /docs/, in the same language. The
// pages of the v2 build are under /v2/ (BASE); their section
// links stay in v2, except Agent proxy, a page of v3 only.
import { BASE, GITHUB_URL, SITE_VERSION } from '../scripts/lib/site.mjs';

export { GITHUB_URL };

const T = {
  en: {
    docs: 'Docs',
    agentProxy: 'Model API relay',
    releases: 'Releases',
    security: 'Security',
    contributing: 'Contributing',
    version: SITE_VERSION === 2 ? 'v3 docs' : 'v2 docs',
    language: 'Language',
    sections: 'Sections',
    menu: 'Menu',
    home: 'ngx_mruby home',
  },
  ja: {
    docs: 'ドキュメント',
    agentProxy: 'モデルAPIの中継',
    releases: 'リリース',
    security: 'セキュリティ',
    contributing: '開発に参加する',
    version: SITE_VERSION === 2 ? 'v3系のドキュメント' : 'v2系のドキュメント',
    language: '言語',
    sections: 'セクション',
    menu: 'メニュー',
    home: 'ngx_mrubyのホーム',
  },
};

export const strings = (lang) => T[lang === 'ja' ? 'ja' : 'en'];

export function sectionLinks(lang) {
  const t = strings(lang);
  const p = lang === 'ja' ? '/ja' : '';
  const b = `${BASE}${p}`;
  return [
    { key: 'docs', label: t.docs, href: SITE_VERSION === 2 ? `${b}/` : `${b}/docs/` },
    { key: 'agent-proxy', label: t.agentProxy, href: `${p}/guides/agent-proxy/` },
    { key: 'releases', label: t.releases, href: `${b}/releases/` },
    { key: 'security', label: t.security, href: `${b}/security/` },
    { key: 'contributing', label: t.contributing, href: `${b}/contributing/` },
  ];
}

export function versionLink(lang) {
  const p = lang === 'ja' ? '/ja' : '';
  return { label: strings(lang).version, href: SITE_VERSION === 2 ? `${p}/docs/` : `/v2${p}/` };
}

// The same page in the other language (site/DESIGN.md, "Components and interactions"): /ja/<path> and /<path>, and
// /v2/ja/<path> and /v2/<path> in the v2 build.
export function otherLanguage(lang, pathname) {
  const rest = BASE && pathname.startsWith(`${BASE}/`) ? pathname.slice(BASE.length) : pathname;
  if (lang === 'ja') {
    return { lang: 'en', label: 'English', href: BASE + rest.replace(/^\/ja(\/|$)/, '/') };
  }
  return { lang: 'ja', label: '日本語', href: `${BASE}/ja${rest === '/' ? '/' : rest}` };
}

// The section link of the current page, by its path.
export function currentSection(lang, pathname) {
  const p = lang === 'ja' ? '/ja' : '';
  if (BASE && pathname.startsWith(`${BASE}/`)) {
    // The index of the v2 build, /v2/, is its documentation index.
    pathname = pathname.slice(BASE.length);
    if (pathname === `${p}/`) return 'docs';
  }
  if (pathname.startsWith(`${p}/releases/`)) return 'releases';
  if (pathname.startsWith(`${p}/guides/agent-proxy/`)) return 'agent-proxy';
  if (pathname.startsWith(`${p}/security/`)) return 'security';
  if (pathname.startsWith(`${p}/contributing/`)) return 'contributing';
  if (pathname === `${p}/` || pathname === '/ja/' || pathname.startsWith(`${p}/404`)) return null;
  return 'docs';
}
