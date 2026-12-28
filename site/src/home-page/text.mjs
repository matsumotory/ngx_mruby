// Every word of the home pages (site/DESIGN.md, "The words of the home
// page"), in both languages. Home.astro puts them in place, and the checks
// read them here, so a changed word is changed in this file only.
//
// In a title or a heading, each item of the list is a line of its own
// (typeset.mjs). check-home.mjs holds the number of characters.
export const HOME = {
  ja: {
    title: ['Rubyとnginxで制御する', 'AIゲートウェイ'],
    // For a search engine and a shared link
    description: 'nginxで動くAIゲートウェイ。モデルの振り分け、トークンの上限、MCPのツールの許可を、Rubyで書いて設定できます。',
    // The versions, from the git tags: before v3.0.0 the newest pre-release
    // and the stable release, afterwards the stable release only
    inDevelopment: '(開発中)', stable: '(安定版)',
    // Everything a reader does here is to ask an agent. The texts are in asks.mjs. `pill` is the button of the header,
    // which has the room for a short one only: the name beside the logo goes first where there is none.
    ask: 'エージェントに頼む', pill: 'エージェントで試す',
    own: '自分の言葉で頼む',
    copy: '頼む文をコピー', copied: 'コピーしました', share: 'アプリに送る',
    select: 'コピーできません。選んだ文を写してください', close: '閉じる',
    by: '松本亮介',
    tryIt: '自分のエージェントで試す', others: 'ほかのことを頼む',
    notes: { free: 'APIキーなしで試せます', license: ['MITライセンスの', 'オープンソース', 'です。'], version: '試せるのは開発中のv3です。' },
    watch: '約1分で見る', pause: '一時停止', replay: '最初から見る', top: '先頭へ戻る',
    scheme: '塗装', schemes: { midnight: 'ミッドナイト', gunmetal: 'ガンメタル', candy: 'キャンディ' },
    enter: ['AIエージェントの', 'リクエストが入る'],
    scenes: { route: ['送り先を替えるなら', 'Rubyを1行書き換える'], budget: ['トークンを使いすぎたら', '次のリクエストを断る'], tools: ['許可のないキーなら', 'MCPの呼び出しを断る'], key: ['許可のあるキーなら', '同じ呼び出しを通す'] },
    name: ['送り先も上限も権限も', 'Rubyで決める'],
    // What the pictures show, for a screen reader
    engine: '暗いスタジオに置いた、全塗装のX型エンジン。中心にルビーが1つあり、赤い光がまっすぐ下へ出ている。',
    shows: {
      route: 'model-aのリクエストが、ルビーを通ってapi_aへ届く。Rubyの1行をapi_bに書き換えると、次の同じリクエストはapi_bへ届く。',
      budget: 'Rubyの1行で上限を200にすると、赤い輪がその高さまで上がる。モデルAPIの応答が返るたびに、使ったトークンが金の輪になって積もる。上限を超えると弁が閉じ、次のリクエストは入口で弾き返される。',
      tools: 'readerとしてつなぐと、searchとfetchの口だけが開き、writeの呼び出しは断られる。',
      key: 'writerとしてつなぎ直すとwriteの口も開き、同じ呼び出しが通る。',
    },
  },
  en: {
    title: ['An AI gateway', 'inside nginx,', 'scripted in Ruby'],
    description: 'An AI gateway built on nginx. Ruby inside nginx routes by model, stops at the token budget and chooses which MCP tools pass.',
    inDevelopment: ' (dev)', stable: ' (stable)',
    ask: 'Ask your agent', pill: 'Ask your agent',
    own: 'Ask in my own words',
    copy: 'Copy the prompt', copied: 'Copied', share: 'Send to an app',
    select: 'Could not copy. Copy the selected text.', close: 'Close',
    by: 'Ryosuke Matsumoto',
    tryIt: 'Try it with your agent', others: 'Ask for something else',
    notes: { free: 'No API key needed to try it', license: ['', 'Open source', ' under the MIT license.'], version: 'What you try is v3, in development.' },
    watch: 'Watch in a minute', pause: 'Pause', replay: 'Watch again', top: 'Back to the start',
    scheme: 'Paint', schemes: { midnight: 'Midnight', gunmetal: 'Gunmetal', candy: 'Candy' },
    enter: ['Requests from AI agents', 'go in here'],
    scenes: { route: ['To change the route,', 'edit one line of Ruby'], budget: ['Over the token limit,', 'the next call is refused'], tools: ['Without access,', 'an MCP call is refused'], key: ['With an allowed key,', 'the same call passes'] },
    name: ['Routes, limits and access,', 'all decided in Ruby'],
    engine: 'An X-shaped engine, painted all over, in a dark studio. One ruby sits at its center, and a red light goes straight down from it.',
    shows: {
      route: 'A request for model-a goes through the ruby to api_a. When its line of Ruby says api_b, the next request, which is the same, goes to api_b.',
      budget: 'A line of Ruby sets the limit to 200, and a red ring goes up to it. With every answer of the model API, the tokens it has used pile up as gold rings. Beyond the limit a valve shuts, and the next request is thrown back at the intake.',
      tools: 'With the key of reader, only search and fetch open, and a call of write is refused.',
      key: 'With the key of writer, write opens too, and the same call goes through.',
    },
  },
};

// The Ruby that decides in each scene, word for word as it stands in the file
// (check-home.mjs compares them), where a test runs it. The letters are on the
// machine (bars_wanted() in site/art/film/rig.py), and a screen reader gets
// them from here. It is the same in both languages. The scenes change a
// line: api_a becomes api_b, 200 is set, and writer takes the place of reader.
export const RUBY = {
  file: 'test/html/home_gateway.rb',
  route: ['"model-a" => "api_a"'],
  budget: ['"tokens" => 200'],
  tools: ['"reader" => %w[search fetch]'],
  key: ['"writer" => %w[search fetch write]'],
};
