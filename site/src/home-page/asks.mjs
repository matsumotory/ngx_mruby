// What a reader can ask an agent for on the home pages (site/DESIGN.md, "The
// asks of the home page"), in both languages and in the order in which they
// stand at the end of the page (Handover.astro). Each ask is a short name, what
// one says to the agent, in two lines, and the text to copy, in three parts:
// the same words, the page that the agent reads, and a few short rules, one
// thing each. check-home.mjs checks their size and their URLs.
//
// A | is a place where a line may break, and not part of the copied text. A
// URL stands at the end of its line, so that a client that links it keeps it
// whole.
import { SITE_URL } from '../../scripts/lib/site.mjs';

/** The words before the URL, and what the page does not show of it (typeset.mjs) */
export const READ = { ja: '読むページ: ', en: 'Read: ' };
const text = (lang, want, page, rules) => [want, `${READ[lang]}${SITE_URL}/${page}`, ...rules.map((rule) => `- ${rule}`)];
const ja = (name, say, ...parts) => ({ name, say, lines: text('ja', `${say.join('|')}。`, ...parts) });
const en = (name, say, ...parts) => ({ name, say, lines: text('en', `${say.join(' ')}.`, ...parts) });
const JA_INDEX = 'ja/llms.txt', EN_INDEX = 'llms.txt';
const CONFIRM = { ja: '差分を|見せて、|承認を|待って', en: 'Show me the diff and wait for my approval' };
const TRY = { ja: 'テスト用の|nginxで|試して', en: 'Try it on a test nginx' };

export const ASKS = {
  ja: {
    docker: ja('試す', ['AIゲートウェイを', 'Dockerで試したい'], 'markdown/ja/guides/agent-proxy.md', [
      'Dockerと|空きポートを|先に|確かめて', '作る|物を|見せて、|承認を|待って', '通る例と|止まる例を|見せて', '最後に、|消し方を|教えて',
    ]),
    install: ja('導入', ['いまのnginxに', 'ngx_mrubyを入れたい'], 'markdown/ja/guides/install.md', [
      'OSと|nginxの版を|先に|確かめて', '合うのは|v2系か|v3系か|教えて', '別の|場所で|ビルドして|試して', '戻し方を|見せて、|承認を|待って',
    ]),
    route: ja('振り分け', ['モデル名で', '転送先を選びたい'], 'markdown/ja/guides/proxy-examples.md', [
      '設定と|版を|先に|確かめて', 'モデルと|転送先は、|私に|聞いて', 'APIキーは|表示しないで', TRY.ja, CONFIRM.ja,
    ]),
    budget: ja('予算', ['トークンの予算で', '止めたい'], 'markdown/ja/guides/proxy-examples.md', [
      '設定と|版を|先に|確かめて', '上限と|期間は、|私に|聞いて', 'APIキーは|表示しないで', TRY.ja, CONFIRM.ja,
    ]),
    tools: ja('ツール', ['使えるMCPの', 'ツールを絞りたい'], 'markdown/ja/guides/mcp-tool-profiles.md', [
      'v3.0.0-rc.5|以降かを|先に|確かめて', '相手と|ツールは、|私に|聞いて', 'トークンは|表示しないで', TRY.ja, CONFIRM.ja,
    ]),
    own: ja('自分の規則', ['自分の規則を', 'Rubyで書きたい'], JA_INDEX, [
      'どんな|規則か、|先に|聞いて', '設定と|版を|確かめて', 'ワーカーを|止めない|書き方で', TRY.ja, CONFIRM.ja,
    ]),
    docs: ja('使い方', ['ngx_mrubyの', '使い方を教えて'], JA_INDEX, [
      '何を|知りたいか、|先に|聞いて', '使っている|版も|確かめて', '答えに|使った|ページも|示して', '文書に|無いことは、|そう|言って', '実行や|変更は|しないで',
    ]),
    upgrade: ja('更新', ['ngx_mrubyを', '新しい版に上げたい'], JA_INDEX, [
      'いまの版の|脆弱性を|先に|調べて', '設定に|関わる|変更だけ|見せて', TRY.ja, '戻し方を|見せて、|承認を|待って',
    ]),
    debug: ja('原因調査', ['動かない原因を', '調べて'], JA_INDEX, [
      '何が|起きているか、|先に|聞いて', 'エラーログと|設定を|読んで', 'キーや|トークンは|表示しないで', '直す前に、|原因と|差分を|見せて',
    ]),
  },
  en: {
    docker: en('Try it', ['I want to try the', 'AI gateway with Docker'], 'markdown/guides/agent-proxy.md', [
      'First check Docker and the free ports', 'Show me what you create, and wait for my approval', 'Show me a request that passes and one that stops', 'At the end, tell me how to remove it',
    ]),
    install: en('Install', ['I want to add ngx_mruby', 'to my nginx'], 'markdown/guides/install.md', [
      'First check my OS and nginx version', 'Tell me which one fits, v2 or v3', 'Build and try it in a separate place', 'Show me how to go back, and wait for my approval',
    ]),
    route: en('Route', ['I want to choose the', 'model API by model name'], 'markdown/guides/proxy-examples.md', [
      'First check my configuration and version', 'Ask me for the models and where they go', 'Do not print the API keys', TRY.en, CONFIRM.en,
    ]),
    budget: en('Budget', ['I want to stop a key', 'at its token budget'], 'markdown/guides/proxy-examples.md', [
      'First check my configuration and version', 'Ask me for the limit and its period', 'Do not print the API keys', TRY.en, CONFIRM.en,
    ]),
    tools: en('Tools', ['I want to choose which', 'MCP tools can be used'], 'markdown/guides/mcp-tool-profiles.md', [
      'First check that I have v3.0.0-rc.5 or later', 'Ask me for the clients and their tools', 'Do not print the tokens', TRY.en, CONFIRM.en,
    ]),
    own: en('My rule', ['I want to write', 'my own rule in Ruby'], EN_INDEX, [
      'First ask me what the rule is', 'Check my configuration and version', 'Do not block the worker', TRY.en, CONFIRM.en,
    ]),
    docs: en('How to', ['Show me how to', 'use ngx_mruby'], EN_INDEX, [
      'First ask me what I want to know', 'Check which version I use', 'Name the pages you used', 'Say so if it is not documented', 'Do not run or change anything',
    ]),
    upgrade: en('Upgrade', ['I want to upgrade', 'ngx_mruby'], EN_INDEX, [
      'First check my version for vulnerabilities', 'Show me only the changes that affect my setup', TRY.en, 'Show me how to go back, and wait for my approval',
    ]),
    debug: en('Debug', ['Find out why ngx_mruby', 'does not work'], EN_INDEX, [
      'First ask me what happens', 'Read the error log and the configuration', 'Do not print keys or tokens', 'Show me the cause and a diff before you fix it',
    ]),
  },
};
/** The ask of each scene of the film */
export const SCENE_ASKS = ['route', 'budget', 'tools'];

// What a reader writes. The third line has the reader's own words after `goal`,
// or `open` for a reader who has written nothing (ask.js).
const own = (lang, index, want, goal, open, rules) => {
  const [first, page, ...rest] = text(lang, want, index, rules);
  return { goal, open, lines: [first, page, open, ...rest] };
};
export const OWN = {
  ja: own('ja', JA_INDEX, 'ngx_mrubyを|使うのを|手伝って。', 'したいこと: ', 'したいことは、私に聞いて。', [
    '設定と|版を|先に|確かめて', '足りないことは、|私に|聞いて', '実行の|前に|見せて、|承認を|待って',
  ]),
  en: own('en', EN_INDEX, 'Help me use ngx_mruby.', 'What I want: ', 'Ask me what I want to do.', [
    'First check my configuration and version', 'Ask me for whatever is missing', 'Show me what you will do, and wait for my approval',
  ]),
};
export const OWN_LINE = 2;

/** The text of an ask as it is copied */
export const copied = (lines) => lines.join('\n').replaceAll('|', '');
export const askText = (lang, id) => copied(ASKS[lang][id].lines);
/** The text around a reader's own words */
export const ownText = (lang, words) => {
  const { goal, open, lines } = OWN[lang];
  return copied(lines).split('\n').map((line, i) => (i === OWN_LINE ? (words ? goal + words : open) : line)).join('\n');
};
