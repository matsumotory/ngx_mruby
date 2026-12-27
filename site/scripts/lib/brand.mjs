// The sharing cards (site/DESIGN.md, "Sharing and README identity"): one for the 2.x pages
// under /v2/, one for the 3.x pages. scripts/render-brand.mjs draws them.
// A new drawing gets a new file name, so that services that cached the old
// card fetch the new one; the old files stay for links that name them.
export const SHARE_IMAGE = {
  file: 'brand/ngx-mruby-share-stable-2.png',
  width: 1200,
  height: 630,
  type: 'image/png',
  alt: 'ngx_mruby. Ruby inside nginx. HTTP and stream.',
};

export const V3_SHARE_IMAGE = {
  file: 'brand/ngx-mruby-share-v3-5.png',
  width: 1200,
  height: 630,
  type: 'image/png',
  alt: 'ngx_mruby v3, in development. An AI gateway inside nginx, scripted in Ruby. An X-shaped engine, painted all over, with one ruby at its center.',
};
export const shareImageForVersion = version => version === 2 ? SHARE_IMAGE : V3_SHARE_IMAGE;
