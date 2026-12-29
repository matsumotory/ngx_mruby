// What a reader can talk over with an agent on the home pages (site/DESIGN.md,
// "The asks of the home page"), in both languages. Each ask is a topic, as the
// lists of the page name it, and the text to copy, in three parts: what the
// reader wants to talk over, the page that the agent reads, and a few short
// rules, one thing each. The agent asks first how the reader's system is, then
// compares ways to do it, shows an example of the one that the reader has
// chosen, and runs nothing before the reader has agreed. The buttons of the
// page open the cards with the texts (AskCards.astro). check-home.mjs checks
// their size and their URLs.
//
// A | is a place where a line may break, and not part of the copied text. A
// URL stands at the end of its line, so that a client that links it keeps it
// whole.
import { SITE_URL } from '../../scripts/lib/site.mjs';

/** The words before the URL, and what the page does not show of it (typeset.mjs) */
export const READ = { ja: '読むページ: ', en: 'Read: ' };
const text = (lang, want, page, rules) => [want, `${READ[lang]}${SITE_URL}/${page}`, ...rules.map((rule) => `- ${rule}`)];
const ja = (topic, want, page, rules) => ({ topic, lines: text('ja', want, page, rules) });
const en = (topic, want, page, rules) => ({ topic, lines: text('en', want, page, rules) });
const JA_INDEX = 'ja/llms.txt', EN_INDEX = 'llms.txt';
const EXAMPLE = { ja: '選んだ案の|設定と|Rubyの例を|見せて', en: 'Show me the configuration and the Ruby of the one I choose' };
const WAIT = { ja: '私が|承認するまで、|実行も|変更も|しないで', en: 'Run and change nothing before I agree' };
const SECRETS = { ja: 'キーや|トークンは|表示しないで', en: 'Do not print keys or tokens' };
const TRY = { ja: '私が|承認したら、|テスト用の|nginxで|試して', en: 'When I agree, try it on a test nginx' };

export const ASKS = {
  ja: {
    use: ja('自分のシステムでの使い方', 'ngx_mrubyを|自分のシステムで|どう使えるか、|相談したい。', JA_INDEX, [
      'まず、|いまの構成と|困っていることを|私に聞いて', '合う使い方を|2つか|3つ、|良い点と|注意点も|出して', EXAMPLE.ja, WAIT.ja,
    ]),
    route: ja('モデルAPIの使い分け', 'モデルAPIの|送り先を|どう使い分けるか、|相談したい。', 'markdown/ja/guides/proxy-examples.md', [
      'まず、|使うモデルと|分けたい理由を|私に聞いて', '分け方の案を、|良い点と|注意点で|比べて', EXAMPLE.ja, SECRETS.ja, WAIT.ja,
    ]),
    budget: ja('トークンの使いすぎ対策', 'トークンの|使いすぎを|どう止めるか、|相談したい。', 'markdown/ja/guides/proxy-examples.md', [
      'まず、|止めたい相手と|上限と|期間を|私に聞いて', '上限を|超えたときの|動きの案を|比べて', EXAMPLE.ja, SECRETS.ja, WAIT.ja,
    ]),
    tools: ja('MCPツールの制限', '使えるMCPツールを|どう分けるか、|相談したい。', 'markdown/ja/guides/mcp-tool-profiles.md', [
      'まず、|MCPサーバーと|使う相手を|私に聞いて', '相手ごとに|許可する|ツールの案を|出して', EXAMPLE.ja, SECRETS.ja, WAIT.ja,
    ]),
    install: ja('いまのnginxへの導入', 'いまのnginxに|ngx_mrubyを|入れるか、|相談したい。', 'markdown/ja/guides/install.md', [
      'まず、|OSと|nginxの版と|使いたい機能を|確かめて', 'v2系と|v3系の|どちらが合うか、|理由も|教えて', '入れ方と|戻し方を|見せて', WAIT.ja,
    ]),
    docker: ja('Dockerでの動作確認', 'AIゲートウェイが|動くところを、|Dockerで見たい。', 'markdown/ja/guides/gateway.md', [
      'まず、|Dockerと|空きポートを|確かめて', '作る物を|見せて、|承認を|待って', '通る例と|止まる例を|見せて', '消し方も|教えて', '最後に、|私の|システムでの|使い方を|一緒に|考えて',
    ]),
    own: ja('自分の規則の書き方', '自分の規則を|Rubyで|どう書くか、|相談したい。', JA_INDEX, [
      'まず、|どんな規則かを|私に聞いて', '近い例が|文書に|あるか|調べて', 'ワーカーを|止めない|書き方で|例を|見せて', TRY.ja,
    ]),
    upgrade: ja('新しい版への更新', 'ngx_mrubyを|新しい版に|上げるか、|相談したい。', JA_INDEX, [
      'まず、|いまの版と|設定を|確かめて', '脆弱性と、|設定に|関わる|変更だけ|教えて', '上げ方と|戻し方を|見せて', TRY.ja,
    ]),
    debug: ja('動かない原因の調査', 'ngx_mrubyが|動かない原因を、|一緒に調べて|ほしい。', JA_INDEX, [
      'まず、|何が|起きているかを|私に聞いて', 'エラーログと|設定を|読んで', '原因の候補を、|確かめ方も|つけて|挙げて', SECRETS.ja, '直す前に、|差分を|見せて、|承認を|待って',
    ]),
  },
  en: {
    use: en('Use it in my system', 'I want to talk over how my system could use ngx_mruby.', EN_INDEX, [
      'First ask me about my setup and what I need', 'Give me two or three ways to use it, with pros and cons', EXAMPLE.en, WAIT.en,
    ]),
    route: en('Route to model APIs', 'I want to talk over how to route calls to model APIs.', 'markdown/guides/proxy-examples.md', [
      'First ask me which models I use, and why to split them', 'Compare ways to split them, with pros and cons', EXAMPLE.en, SECRETS.en, WAIT.en,
    ]),
    budget: en('Limit token use', 'I want to talk over how to stop too much token use.', 'markdown/guides/proxy-examples.md', [
      'First ask me whom to limit, how much and for how long', 'Compare what can happen beyond the limit', EXAMPLE.en, SECRETS.en, WAIT.en,
    ]),
    tools: en('Restrict MCP tools', 'I want to talk over who may use which MCP tools.', 'markdown/guides/mcp-tool-profiles.md', [
      'First ask me about the MCP servers and who uses them', 'Suggest which tools each of them may use', EXAMPLE.en, SECRETS.en, WAIT.en,
    ]),
    install: en('Add it to my nginx', 'I want to talk over adding ngx_mruby to my nginx.', 'markdown/guides/install.md', [
      'First check my OS, my nginx version and what I want to do', 'Tell me whether v2 or v3 fits, and why', 'Show me how to add it, and how to go back', WAIT.en,
    ]),
    docker: en('See it run in Docker', 'I want to see the AI gateway run in Docker.', 'markdown/guides/gateway.md', [
      'First check Docker and the free ports', 'Show me what you create, and wait for my approval', 'Show me a request that passes and one that stops', 'Tell me how to remove it', 'Then think with me about how my system could use it',
    ]),
    own: en('Write my own rule', 'I want to talk over how to write my own rule in Ruby.', EN_INDEX, [
      'First ask me what the rule is', 'Look for a similar example in the documentation', 'Show me an example that does not block the worker', TRY.en,
    ]),
    upgrade: en('Upgrade ngx_mruby', 'I want to talk over upgrading ngx_mruby.', EN_INDEX, [
      'First check my version and my configuration', 'Tell me only the vulnerabilities and changes that affect it', 'Show me how to upgrade, and how to go back', TRY.en,
    ]),
    debug: en('Find out why it fails', 'I want to find out with you why ngx_mruby fails.', EN_INDEX, [
      'First ask me what happens', 'Read the error log and the configuration', 'Name possible causes, and how to check each', SECRETS.en, 'Show me a diff before you fix it, and wait for my approval',
    ]),
  },
};
/**
 * What the card of the header offers, in groups: what it is used for, how one starts, what comes later, and the reader's
 * own words. The first ones stand at the end of the page as well.
 */
export const GROUPS = [['use', 'route', 'budget', 'tools'], ['install', 'docker', 'own'], ['upgrade', 'debug'], ['words']];
export const LIST = GROUPS.flat(), TOPICS = LIST.slice(0, 6);
/** What the button of a scene hands over */
export const SCENE_ASKS = { route: 'route', budget: 'budget', tools: 'tools' };

// The words of the reader: for what the list does not have, the agent asks, or
// the reader writes it into the third line, on the card.
const own = (lang, index, want, goal, rules) => text(lang, want, index, rules).toSpliced(2, 0, goal);
export const OWN = {
  ja: own('ja', JA_INDEX, 'ngx_mrubyに|ついて|相談したい。', 'したいことは、|私に|聞いて。', [
    '設定と|版を|先に|確かめて', '足りないことは、|私に|聞いて', WAIT.ja,
  ]),
  en: own('en', EN_INDEX, 'I want to talk something over about ngx_mruby.', 'Ask me what I want to do.', [
    'First check my configuration and version', 'Ask me for whatever is missing', WAIT.en,
  ]),
};

/** The text of an ask as it is copied */
export const askText = (lang, id) => (id === 'words' ? OWN[lang] : ASKS[lang][id].lines).join('\n').replaceAll('|', '');
