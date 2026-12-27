// Every word of the home pages (site/DESIGN.md, "The words of the home
// page"), in both languages. Home.astro puts them in place, and the checks
// read them here, so a changed word is changed in this file only.
//
// A | is a place where a line may break, and a ~ a space where it may not. In
// a title or a heading, each item of the list is a line of its own.
// typeset.mjs makes the HTML of them, and check-home.mjs holds the number of
// characters.
export const HOME = {
  ja: {
    title: ['nginxで動く', 'Rubyで書く', 'AIゲート|ウェイ'],
    // For a search engine and a shared link
    description: 'nginxで動くAIゲートウェイ。モデルでの振り分け、トークンの予算、MCPのツールの選択を、nginxの中のRubyで決める。',
    // The versions, from the git tags: before v3.0.0 the newest pre-release
    // and the stable release, afterwards the stable release only
    inDevelopment: '(開発中)', stable: '(安定版)',
    // Everything a reader does here is to ask an agent. The texts are in asks.mjs.
    ask: 'エージェントに頼む', first: { docker: 'Dockerで試す', install: 'nginxに入れる' }, more: 'ほか', askThis: 'これを頼む',
    goal: 'したいことを書く', goalName: 'したいこと', own: '自分の言葉で頼む', send: '頼む文をコピー',
    copy: '頼む文をコピー', copied: 'コピーしました', failed: 'コピー失敗',
    select: 'コピーできません。選んだ文を写してください', close: '閉じる',
    // The plate at the foot of the engine
    plate: { docs: '文書', project: '開発', author: '作者', license: '許諾' },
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
    inDevelopment: ' (pre-release)', stable: ' (stable)',
    ask: 'Ask your agent', first: { docker: 'Try with Docker', install: 'Install it' }, more: 'More', askThis: 'Ask for this',
    goal: 'What do you want to do?', goalName: 'What you want', own: 'Ask in your own words', send: 'Copy the prompt',
    copy: 'Copy the prompt', copied: 'Copied', failed: 'Failed',
    select: 'Could not copy. Copy the selected text.', close: 'Close',
    plate: { docs: 'Read', project: 'Project', author: 'Author', license: 'License' },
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
