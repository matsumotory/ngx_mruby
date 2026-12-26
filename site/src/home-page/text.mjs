// Every word of the home pages (site/DESIGN.md, "The words of the home
// page"), in both languages. Home.astro puts them in place, and the checks
// read them here, so a changed word is changed in this file only.
//
// A | is a place where a line may break, and a ~ a space where it may not. In
// a title or a heading, each item of the list is a line of its own.
// typeset.mjs makes the HTML of them, and check-home.mjs holds the number of
// characters.
import { SITE_URL } from '../../scripts/lib/site.mjs';

export const HOME = {
  ja: {
    title: ['nginxで動く', 'Rubyで書く', 'AIゲート|ウェイ'],
    // For a search engine and a shared link
    description: 'nginxで動くAIゲートウェイ。モデルでの振り分け、トークンの予算、MCPのツールの選択を、nginxの中のRubyで決める。',
    // The versions, from the git tags: before v3.0.0 the newest pre-release
    // and the stable release, afterwards the stable release only
    gatewayFrom: 'AIゲートウェイはv3から:', inDevelopment: '(開発中)', stable: '安定版:',
    // The prompt for an agent, its button, and the heading of its plate
    prompt: `${SITE_URL}/ja/llms.txt を読んで、|ngx_mrubyを|使うのを|手伝って。|何を|したいかを|先に|聞いて。|実行や|変更の|前に、|内容を見せて。`,
    copy: 'エージェントに|導入を|頼む文をコピー', copied: 'コピーしました', failed: 'コピー失敗',
    select: 'コピーできません。選んだ文を写してください', promptTitle: 'エージェントに渡す文',
    docker: 'Dockerで試す', dockerTitle: 'Dockerで試す(v3の開発版)', copyCommand: 'コマンドをコピー',
    next: '次はリクエストを送る', nextAnchor: 'リクエストを送る',
    stop: '動きを止める', start: '動かす',
    scheme: '塗装', schemes: { midnight: 'ミッドナイト', gunmetal: 'ガンメタル', candy: 'キャンディ' },
    scenes: { route: ['モデル名で', '振り分ける'], budget: ['トークンの', '予算で止める'], tools: ['MCPのツールを', '選んで通す'] },
    // What the pictures show, for a screen reader
    engine: '暗いスタジオに置いた、全塗装のX型エンジン。中心にルビーが1つあり、赤い光がまっすぐ下へ出ている。',
    shows: {
      route: 'モデルAのリクエストはAへ、モデルBのリクエストはBへ、ルビーを通って届く。モデルCのリクエストは403で戻る。',
      budget: 'モデルAPIの応答に載る入力と出力のトークンを、キーごとに数える。上限に達すると、次のリクエストは429で戻る。',
      tools: 'search_documentsはルビーを通ってMCPサーバーへ届き、write_noteは403で戻る。',
    },
  },
  en: {
    title: ['An AI gateway', 'inside nginx,', 'scripted in Ruby'],
    description: 'An AI gateway built on nginx. Ruby inside nginx routes by model, stops at the token budget and chooses which MCP tools pass.',
    gatewayFrom: 'AI gateway, from v3:', inDevelopment: ' (pre-release)', stable: 'Stable:',
    prompt: `Read ${SITE_URL}/llms.txt and help me use ngx_mruby. First ask me what I want to do. Show me what you will do before you run or change anything.`,
    copy: 'Copy the setup prompt for your agent', copied: 'Copied', failed: 'Failed',
    select: 'Could not copy. Copy the selected text.', promptTitle: 'The prompt for your agent',
    docker: 'Try with Docker', dockerTitle: 'Try with Docker (v3, in development)', copyCommand: 'Copy command',
    next: 'Next: send a request', nextAnchor: 'send-a-request',
    stop: 'Stop motion', start: 'Start motion',
    scheme: 'Paint', schemes: { midnight: 'Midnight', gunmetal: 'Gunmetal', candy: 'Candy' },
    scenes: { route: ['Route by', 'model name'], budget: ['Stop at the', 'token budget'], tools: ['Choose which', 'MCP tools pass'] },
    engine: 'An X-shaped engine, painted all over, in a dark studio. One ruby sits at its center, and a red light goes straight down from it.',
    shows: {
      route: 'The request for model A reaches A and the request for model B reaches B through the ruby. The request for model C returns with 403.',
      budget: 'The input and output tokens that the answers report are counted per key. Once a key reaches its limit, its next request gets 429.',
      tools: 'search_documents passes the ruby and reaches the MCP server. write_note returns with 403.',
    },
  },
};

// The section of a guide that the heading of each scene opens
export const GUIDES = {
  ja: { route: '/guides/proxy-examples/#1-モデル名で転送先を選ぶ', budget: '/guides/proxy-examples/#3-使用量をキーに加算する', tools: '/guides/mcp-tool-profiles/' },
  en: { route: '/guides/proxy-examples/#1-route-by-model-name', budget: '/guides/proxy-examples/#3-charge-usage-to-the-key', tools: '/guides/mcp-tool-profiles/' },
};

// The Ruby that decides in each scene, as it stands in the file that is
// named with it but for the marks (check-home.mjs compares them): the line
// for a request that passes, and the one that refuses. In the third scene one
// line does both. It is the same in both languages.
export const RUBY = {
  route: {
    file: 'examples/agent-proxy/proxy.rb',
    lines: ['spec = MODELS[model]', 'return reject(r,~403, "this key may not use the model on~#{r.uri}")'],
  },
  budget: {
    file: 'examples/agent-proxy/proxy.rb',
    lines: [
      `dict.get(|"tokens:#{client['id']}").to_i >=~client['tokens']`,
      `return reject(r,~429, 'the budget of this key is used up', BUDGET_PERIOD)`,
    ],
  },
  tools: {
    file: 'test/html/mcp_tool_profiles.rb',
    lines: ['return endpoint[:tools]|.check(profile,~mcp) if~mcp.tool_call?'],
  },
};
/** Words without the marks for their lines */
export const plain = (words) => words.replaceAll('|', '').replaceAll('~', ' ');

// One command, on three lines. The && ends a line, because a reader who
// copies the text by hand gets the line breaks, and a shell reads on after
// a line that ends with && but not before one that starts with it.
export const COMMAND = [
  'git clone --branch next https://github.com/matsumotory/ngx_mruby.git &&',
  'cd ngx_mruby/examples/agent-proxy &&',
  'docker compose up --build --wait',
];
