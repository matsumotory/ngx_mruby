// The two parts of tokens.css (lib/postcss-home-tokens.mjs): every page gets
// the file without the rules of [data-home], `tokens.css?home` is these rules
// alone, and other files stay as they are.
//
//   node scripts/test-home-tokens.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import postcss from 'postcss';
import homeTokens from './lib/postcss-home-tokens.mjs';
import { TOKENS_CSS } from './lib/tokens.mjs';

const source = fs.readFileSync(TOKENS_CSS, 'utf8');
const build = async (from) => (await postcss([homeTokens()]).process(source, { from })).css;
// Each rule with the @media around it, in the order of the file
const rules = (css) => {
  const found = [];
  postcss.parse(css).walkRules((rule) => found.push([rule.parent.params ?? '', rule.selector, ...rule.nodes.filter((n) => n.type === 'decl').map(String)].join('\n')));
  return found;
};
const all = rules(source);
const home = all.filter((rule) => rule.includes('[data-home]'));
assert.equal(home.length, 1, 'tokens.css has one block for data-home');
assert.deepEqual(rules(await build(TOKENS_CSS)), all.filter((rule) => !home.includes(rule)));
assert.deepEqual(rules(await build(`${TOKENS_CSS}?home`)), home);
postcss.parse(await build(`${TOKENS_CSS}?home`)).walkAtRules((rule) => assert.fail(`an empty @${rule.name} stays`));
assert.equal(await build(TOKENS_CSS.replace('tokens.css', 'site.css')), source);
console.log(`test-home-tokens: ok; ${all.length - home.length} rules for every page, ${home.length} for a page with data-home`);
