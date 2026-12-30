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
    description: 'nginxで動くAIゲートウェイ。モデルの振り分け、トークンの上限、MCPツールの権限を、Rubyで書いて設定できます。',
    // The versions, from the git tags: before v3.0.0 the newest pre-release
    // and the stable release, afterwards the stable release only
    inDevelopment: '(開発中)', stable: '(安定版)',
    // Everything a reader does here is to talk it over with an agent. The texts are in asks.mjs. `pill` is the button of the
    // header, which has the room for a short one only: the name beside the logo goes first where there is none.
    ask: 'エージェントと相談する', pill: 'エージェントと相談',
    own: 'そのほかの相談',
    copy: 'プロンプトをコピー', copied: 'コピーしました', share: '共有', apps: 'アプリで開く',
    select: 'コピーできませんでした。選択した文をコピーしてください', close: '閉じる',
    by: '松本亮介',
    tryIt: 'エージェントと相談', others: '相談したいこと',
    notes: { license: ['MITライセンスの', 'オープンソース', ''] },
    watch: '40秒で見る', loading: '読み込み中', scroll: 'スクロール', play: '再生', pause: '一時停止', replay: '最初から再生', top: '先頭へ戻る',
    scheme: '塗装', schemes: { midnight: 'ミッドナイト', gunmetal: 'ガンメタル', candy: 'キャンディ' },
    enter: ['エージェントのリクエスト'],
    scenes: { route: ['Rubyを1行書き換えれば', '送り先が変わる'], budget: ['トークンが上限を超えたら', 'リクエストを拒否'], tools: ['権限のないキーなら', 'MCPの呼び出しを拒否'], key: ['権限のあるキーなら', '同じ呼び出しを許可'] },
    name: ['送り先も上限も権限も', 'Rubyで決める'],
    // What the pictures show, for a screen reader
    engine: '暗いスタジオに置いた、全塗装のX型エンジン。中心にルビーが1つあり、赤い光がまっすぐ下へ出ている。',
    shows: {
      route: 'model-aのリクエストが、ルビーを通ってapi_aへ届く。Rubyの1行をapi_bに書き換えると、次の同じリクエストはapi_bへ届く。',
      budget: 'Rubyの1行で上限を200にすると、赤い輪がその高さまで上がる。モデルAPIの応答が返るたびに、使ったトークンが金の輪になって積もる。上限を超えると弁が閉じ、次のリクエストは入口で拒否される。',
      tools: 'readerとしてつなぐと、searchとfetchの口だけが開き、writeの呼び出しは拒否される。',
      key: 'writerとしてつなぎ直すとwriteの口も開き、同じ呼び出しが通る。',
    },
  },
  en: {
    title: ['An AI gateway', 'inside nginx,', 'scripted in Ruby'],
    description: 'An AI gateway built on nginx. Write Ruby to route model requests, enforce token limits and control access to MCP tools.',
    inDevelopment: ' (dev)', stable: ' (stable)',
    ask: 'Ask your agent', pill: 'Ask your agent',
    own: 'Something else',
    copy: 'Copy prompt', copied: 'Copied', share: 'Share', apps: 'Open in an app',
    select: 'Couldn’t copy. Copy the selected text.', close: 'Close',
    by: 'Ryosuke Matsumoto',
    tryIt: 'Ask your agent', others: 'Choose a topic',
    notes: { license: ['', 'Open source', ', MIT license'] },
    watch: '40-second tour', loading: 'Loading', scroll: 'Scroll', play: 'Play', pause: 'Pause', replay: 'Replay', top: 'Back to top',
    scheme: 'Paint', schemes: { midnight: 'Midnight', gunmetal: 'Gunmetal', candy: 'Candy' },
    enter: ['Requests from AI agents'],
    scenes: { route: ['Edit one line of Ruby,', 'and the route changes'], budget: ['Over the token limit,', 'requests are rejected'], tools: ['Without permission,', 'the MCP call is rejected'], key: ['With permission,', 'the same call is allowed'] },
    name: ['Routes, limits and access,', 'all in Ruby'],
    engine: 'An X-shaped engine, painted all over, in a dark studio. One ruby sits at its center, and a red light goes straight down from it.',
    shows: {
      route: 'A request for model-a goes through the ruby to api_a. When its line of Ruby says api_b, the next request, which is the same, goes to api_b.',
      budget: 'A line of Ruby sets the limit to 200, and a red ring goes up to it. With every answer of the model API, the tokens it has used pile up as gold rings. Beyond the limit a valve shuts, and the next request is rejected at the intake.',
      tools: 'With the key of reader, only search and fetch open, and a call to write is rejected.',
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
