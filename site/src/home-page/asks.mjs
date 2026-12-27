// What a reader can ask an agent for on the home pages (site/DESIGN.md, "The
// asks of the home page"), in both languages. Each ask is a title and a
// text to copy: the first line names the page that the agent reads, and the
// others say what it checks, asks, shows and waits for. Asks.astro shows them
// all, and check-home.mjs checks their size and their URLs.
//
// A | is a place where a line may break, and not part of the copied text. A
// URL ends at a space, never at a punctuation mark, so that a client that
// links it keeps it whole.
import { SITE_URL } from '../../scripts/lib/site.mjs';

const page = (route) => `${SITE_URL}/markdown/${route}.md`;
const ja = `${SITE_URL}/ja/llms.txt`, en = `${SITE_URL}/llms.txt`;

export const ASKS = {
  ja: {
    docs: ['使い方を聞く', [
      `${ja} から|要る|ページを|読んで、|ngx_mrubyについての|質問に|答えて。`,
      '知りたいこと: (ここに書く。|空なら|私に|聞いて)',
      `- 先に、|どの|版の|話かを|確かめて。|安定版の|v2系なら ${SITE_URL}/v2/ja/llms.txt から|読んで。`,
      '- 答えに|使った|ページの|URLを|付けて。',
      '- 文書に|無いことと、|開発中や|計画中の|機能は、|そう|言って。',
      '- 答えるだけにして、|実行や|変更はしないで。',
    ]],
    docker: ['Dockerで試す', [
      `${page('ja/guides/agent-proxy')} を|読んで、|ngx_mruby(開発中の|v3系)の|AIゲートウェイを|Dockerで|試すのを|手伝って。`,
      '- 先に、|Dockerが|動くかと、|使う|ポートが|空いているかを|確かめて。|だめなら|私に|聞いて。',
      '- 入れる|物、|作られる|ファイル、|使う|ポートを|見せて。|私が|承認してから|実行して。',
      '- 通る|リクエストと|止まる|リクエストを|ゲートウェイに|送り、|文書の|出力と|比べて|見せて。',
      '- 終わったら、|止め方と|消し方を|見せて。',
    ]],
    install: ['nginxに入れる', [
      `${page('ja/guides/install')} を|読んで、|いまの|nginxに|ngx_mrubyを|入れるのを|手伝って。`,
      '- 先に、|OS、|nginxの|版と|ビルド設定を|確かめて。|nginxが|無ければ|聞いて。',
      '- 安定版の|v2系か|開発中の|v3系か、|使える方と|入れ方を|見せて、|選ばせて。',
      '- 別の|場所で|ビルドし、|文書の|例と、|いまの|設定の nginx -t で|確かめて。',
      '- パッケージを|入れる前と、|いまの|nginxを|変える前に、|内容、|止まる|時間、|戻し方を|見せて|承認を|待って。',
    ]],
    route: ['モデル名で振り分ける', [
      `${page('ja/guides/proxy-examples')} とその|出典を|読んで、|モデル名で|転送先の|モデルAPIを|選ぶ|設定を|作って。`,
      '- 先に、|設定と|版を|確かめて。|例は|開発中の|v3系用なので、|違えば|言って。',
      '- モデル、|転送先、|キーごとに|許可する|モデルは、|私に|聞いて。|キーは|表示しないで。',
      '- 反映する|ファイルを、|同じ|版の|テスト用nginxと|モックで|試し、|通る|例と|403で|止まる|例を|見せて。',
      '- 差分を|見せて。nginx -t が|通り、|私が|承認したら|反映して。',
    ]],
    budget: ['トークンの予算で止める', [
      `${page('ja/guides/proxy-examples')} とその|出典を|読んで、|キーを|トークンの|予算で|止める|設定を|作って。`,
      '- 先に、|設定と|版を|確かめて。|開発中の|v3系が|要る。|キーは|表示しないで。',
      '- 上限、|数え直す|間隔、|金額でも|止めるか、|ストリーム以外(例は|数えない)の|扱いを|私に|聞いて。',
      '- 反映する|ファイルを、|同じ|版の|テスト用nginxと|モックで|試し、|通る|例と|429で|止まる|例を|見せて。',
      '- 差分を|見せて。nginx -t が|通り、|私が|承認したら|反映して。',
    ]],
    tools: ['MCPのツールを選んで通す', [
      `${page('ja/guides/mcp-tool-profiles')} を|読んで、|クライアントごとに|MCPの|ツールを|選ぶ|設定を|作って。`,
      '- 先に、|設定、|ビルドの|タグ(v3.0.0-rc.5以降)、|MCPの|版を|確かめて。|違えば|言って。',
      '- MCPサーバー、|入口の|URL、|トークンの|発行元、|各クライアントの|IDと|ツールを|私に|聞いて。',
      '- テスト用nginxと|モックで、|通る|例と|403で|止まる|例を|見せて。',
      '- 差分を|見せて。nginx -t が|通り、|私が|承認したら|反映して。',
    ]],
    own: ['自分の規則をRubyで書く', [
      `${ja} から|要る|ページを|読んで、|ngx_mrubyで|私の|規則を|書いて。`,
      'したいこと: (ここに書く。|空なら|私に|聞いて)',
      '- 先に、|いまの|設定と|版を|確かめて。|v2系なら、|v2系の|文書に|替えて。',
      '- 使う|フェーズと|理由を|見せて。|ワーカーを|止めないで。|リクエストの|データを|次に|残さないで。',
      '- 動いている|ファイルは|触らず、|写しを|直して|差分を|見せて。',
      '- テスト用nginxで、|規則が|効く|例と|効かない|例を|見せて。',
      '- nginx -t が|通り、|私が|承認したら|反映して。',
    ]],
    upgrade: ['新しい版に上げる', [
      `${ja} から|要る|ページを|読んで、|ngx_mrubyの|更新を|手伝って。`,
      '- 先に、|いまの|版と|脆弱性(GitHubと|リリースノート)を|調べ、|上げる|先の|案と|理由を|見せて|私に|聞いて。',
      '- 間の|版の|ノートから、|設定、|Ruby、|ビルドに|関わる|変更だけを、|ファイルと|行で|見せて。',
      '- v3系へ|移るなら、|移行の|ページも|読んで。',
      '- テスト用nginxで|試して|結果を|見せて。|いまの|データ(Cacheや|Redisなど)は|使わないで。',
      '- 戻し方を|見せて、|私が|承認したら|入れ替えて。',
    ]],
    debug: ['動かない原因を調べる', [
      `${ja} から|要る|ページを|読んで、|ngx_mrubyが|動かない|原因を|調べて。`,
      '起きていること: (ここに書く。|空なら|私に|聞いて)',
      '- 先に、nginx -t -e stderr の|エラーと|版の|行(mechanism enabled)だけ|見て。',
      '- v2系なら|v2系の|文書に|替えて。',
      '- error.log、|設定、|スクリプトを|見て。|変更しないで。|キーや|トークンは|表示しないで。',
      '- 後の|版で|直ったかも|見て。',
      '- 原因、|根拠の|ログと|文書、|直す|差分、|確かめ方を|見せて。',
    ]],
  },
  en: {
    docs: ['Ask how to use it', [
      `Read the pages you need from ${en} and answer my question about ngx_mruby.`,
      'What I want to know: (write it here; if this is empty, ask me)',
      `- First find out which version I mean. For v2, the stable line, start from ${SITE_URL}/v2/llms.txt instead.`,
      '- Give the URL of each page you used.',
      '- Say so if the documents do not cover it, or if a feature is in development or only planned.',
      '- Only answer. Do not run or change anything.',
    ]],
    docker: ['Try it with Docker', [
      `Read ${page('guides/agent-proxy')} and help me try the AI gateway of ngx_mruby (v3, in development) with Docker.`,
      '- First check that Docker runs and that the ports it needs are free. If not, ask me.',
      '- Show me what you will download, the files you will create and the ports you will use. Run it after I approve.',
      '- Send the gateway a request that passes and one that it refuses. Compare the output with the document and show me the result.',
      '- At the end, show me how to stop it and how to remove it.',
    ]],
    install: ['Add it to my nginx', [
      `Read ${page('guides/install')} and help me add ngx_mruby to my nginx.`,
      '- First check my OS, my nginx version and its build options. If you find no nginx, ask me.',
      '- Show me which of v2 (stable) and v3 (in development) fits my nginx, and how to install it. Let me choose.',
      '- Build it in a separate place. Check it there with the example in the document, and with nginx -t on my configuration.',
      '- Before you install packages, and before you change the running nginx, show me what changes, how long nginx stops and how to go back. Wait for my approval.',
    ]],
    route: ['Route by model name', [
      `Read ${page('guides/proxy-examples')} and the sources it links to, and write a configuration that chooses the model API by model name.`,
      '- First check my configuration and versions. The example is for v3, in development: tell me if I have something else.',
      '- Ask me for the models, where each one goes, and which models each key may use. Do not print the keys.',
      '- Test the final files on a test nginx of the same version, with a mock API. Show me a request that passes and one that gets 403.',
      '- Show me the diff. Apply it only after nginx -t passes and I approve.',
    ]],
    budget: ['Stop at the token budget', [
      `Read ${page('guides/proxy-examples')} and the sources it links to, and write a configuration that stops a key at its token budget.`,
      '- First check my configuration and versions. This needs v3, in development. Do not print the keys.',
      '- Ask me for the limit, how long until it resets, whether to limit cost too, and how to treat responses that are not streamed (the example does not count them).',
      '- Test the final files on a test nginx of the same version, with a mock API. Show me a request that passes and one that gets 429.',
      '- Show me the diff. Apply it only after nginx -t passes and I approve.',
    ]],
    tools: ['Choose which MCP tools pass', [
      `Read ${page('guides/mcp-tool-profiles')} and write a configuration that chooses which MCP tools each client may use.`,
      '- First check my configuration, the release tag of my build (v3.0.0-rc.5 or later) and the MCP version. Tell me if something does not fit.',
      '- Ask me for the MCP server, the URL that clients use, the issuer of the tokens, and the ID and tools of each client.',
      '- On a test nginx with a mock server, show me a call that passes and one that gets 403.',
      '- Show me the diff. Apply it only after nginx -t passes and I approve.',
    ]],
    own: ['Write my own rule in Ruby', [
      `Read the pages you need from ${en} and write my rule in Ruby for ngx_mruby.`,
      'What I want: (write it here; if this is empty, ask me)',
      '- First check my configuration and versions. If I run v2, read the v2 documents instead.',
      '- Show me which phase you use and why. Do not block the worker, and do not carry data from one request to the next.',
      '- Leave the live files alone. Edit a copy and show me the diff.',
      '- On a test nginx, show me a request that the rule applies to and one that it does not.',
      '- Apply it only after nginx -t passes and I approve.',
    ]],
    upgrade: ['Upgrade to a newer version', [
      `Read the pages you need from ${en} and help me upgrade ngx_mruby.`,
      '- First check my version and the vulnerabilities that affect it (GitHub and the release notes). Suggest a version, say why, and ask me.',
      '- From the release notes in between, show me only the changes that affect my configuration, scripts and build, with file and line.',
      '- If I move to v3, read the migration page as well.',
      '- Try it on a test nginx and show me the result. Do not use the data of the running one (Cache, Redis and the like).',
      '- Show me how to go back. Replace the running one only after I approve.',
    ]],
    debug: ['Find out why it fails', [
      `Read the pages you need from ${en} and find out why ngx_mruby does not work.`,
      'What happens: (write it here; if this is empty, ask me)',
      '- First run nginx -t -e stderr. Take only its errors and the version line ("mechanism enabled").',
      '- If it is v2, read the v2 documents instead.',
      '- Look at error.log, the configuration and the scripts. Change nothing, and do not print keys or tokens.',
      '- Check whether a newer version already fixes it.',
      '- Show me the cause, the log lines and pages that prove it, the fix as a diff, and how to check it.',
    ]],
  },
};
/** The ask of each scene of the second act */
export const SCENE_ASKS = ['route', 'budget', 'tools'];

// What a reader writes: the text around it, and the one for a reader who has
// written nothing. ask.js puts them together, so they have no marks.
export const OWN = {
  ja: {
    first: `${ja} から要るページを読んで、ngx_mrubyを使うのを手伝って。`,
    goal: 'したいこと: ', open: '- 何をしたいかを、先に聞いて。',
    rest: ['- 先に、いまの設定と版を確かめて。v2系なら、v2系の文書を読んで。', '- 決めることや足りないことは、私に聞いて。', '- 実行や変更の前に、内容を見せて。私が承認してから進めて。'],
  },
  en: {
    first: `Read the pages you need from ${en} and help me use ngx_mruby.`,
    goal: 'What I want: ', open: '- First ask me what I want to do.',
    rest: ['- First check my configuration and versions. If I run v2, read the v2 documents instead.', '- Ask me for whatever is missing or mine to decide.', '- Show me what you will do before you run or change anything, and wait for my approval.'],
  },
};

/** The text of an ask as it is copied */
export const askText = (lang, id) => ASKS[lang][id][1].join('\n').replaceAll('|', '');
