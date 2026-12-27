// The palette and the sizes of a page with data-home stand in tokens.css
// with every other token, but only such a page needs them. The stylesheet
// that every page loads gets tokens.css without the rules of [data-home].
// The document of a page with data-home also imports `tokens.css?home`,
// which is the same file with these rules and nothing else.
// scripts/check-css.mjs checks both in the built pages.
const FILE = /[\\/]src[\\/]styles[\\/]tokens\.css(\?home)?$/;
const HOME = /\[data-home\]/;

export default function homeTokens() {
  return {
    postcssPlugin: 'ngx-mruby-home-tokens',
    Once(root) {
      const found = FILE.exec(root.source?.input.from ?? '');
      if (!found) return;
      const home = Boolean(found[1]);
      root.walkRules((rule) => {
        if (HOME.test(rule.selector) !== home) rule.remove();
      });
      root.walkAtRules((rule) => {
        if (rule.nodes?.every((node) => node.type === 'comment')) rule.remove();
      });
    },
  };
}
homeTokens.postcss = true;
