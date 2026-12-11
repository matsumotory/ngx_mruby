// The published pages whose HTML the job "Verify the published site" of
// site.yml compares with the artifact. screenshots-live.mjs opens them in
// each pattern (the last two at the phone width only), and check-live.mjs
// waits, before it, until every one of them answers the artifact's bytes,
// so that both read the same pages.
import { PHONE } from './patterns.mjs';

export const LIVE_PAGES = [
  { id: 'home', en: '/', ja: '/ja/' },
  { id: 'proxy-examples', en: '/guides/proxy-examples/', ja: '/ja/guides/proxy-examples/' },
  { id: 'v2-entry', en: '/v2/', ja: '/v2/ja/' },
  { id: 'start', en: '/start/', ja: '/ja/start/', phoneOnly: true },
  { id: 'docs', en: '/docs/', ja: '/ja/docs/', phoneOnly: true },
];

// [id, route] of the pages that screenshots-live.mjs opens in one language
// at one width.
export const livePagesFor = (lang, width) =>
  LIVE_PAGES.filter((page) => !page.phoneOnly || width === PHONE.width).map((page) => [page.id, page[lang]]);

// Every route of LIVE_PAGES, in both languages.
export const LIVE_ROUTES = LIVE_PAGES.flatMap((page) => [page.en, page.ja]);
