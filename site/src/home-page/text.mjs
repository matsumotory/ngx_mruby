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
    // Everything a reader does here is to ask an agent. The texts are in asks.mjs.
    ask: 'エージェントに頼む',
    goal: 'したいことを書く', goalName: 'したいこと', own: '自分の言葉', which: '頼むこと',
    copy: '頼む文をコピー', copied: 'コピーしました', share: 'アプリに送る', read: '内容を見る',
    select: 'コピーできません。選んだ文を写してください', close: '閉じる',
    by: '松本亮介',
    watch: '約1分で見る', play: '約1分で見る', pause: '一時停止', replay: '最初から見る', top: '先頭へ戻る',
    scheme: '塗装', schemes: { midnight: 'ミッドナイト', gunmetal: 'ガンメタル', candy: 'キャンディ' },
    scenes: { route: ['モデル名で', '振り分ける'], budget: ['トークンの予算で', '止める'], tools: ['MCPのツールを', '選んで通す'] },
    // What the pictures show, for a screen reader
    engine: '暗いスタジオに置いた、全塗装のX型エンジン。中心にルビーが1つあり、赤い光がまっすぐ下へ出ている。',
    shows: {
      route: 'model-aのリクエストが、ルビーを通ってapi_aへ届く。Rubyの1行をapi_bに書き換えると、次の同じリクエストはapi_bへ届く。',
      budget: 'Rubyの1行で上限を200にすると、赤い輪がその高さまで上がる。モデルAPIの応答が返るたびに、使ったトークンが金の輪になって積もる。上限を超えると弁が閉じ、次のリクエストは入口で弾き返される。',
      tools: 'readerとしてつなぐと、searchとfetchの口だけが開き、writeの呼び出しは断られる。writerとしてつなぎ直すとwriteの口も開き、同じ呼び出しが通る。',
    },
  },
  en: {
    title: ['An AI gateway', 'inside nginx,', 'scripted in Ruby'],
    description: 'An AI gateway built on nginx. Ruby inside nginx routes by model, stops at the token budget and chooses which MCP tools pass.',
    inDevelopment: ' (dev)', stable: ' (stable)',
    ask: 'Ask your agent',
    goal: 'What do you want?', goalName: 'What you want', own: 'My words', which: 'What to ask for',
    copy: 'Copy the prompt', copied: 'Copied', share: 'Send to an app', read: 'See the text',
    select: 'Could not copy. Copy the selected text.', close: 'Close',
    by: 'Ryosuke Matsumoto',
    watch: 'Watch in a minute', play: 'Watch in a minute', pause: 'Pause', replay: 'Watch again', top: 'Back to the start',
    scheme: 'Paint', schemes: { midnight: 'Midnight', gunmetal: 'Gunmetal', candy: 'Candy' },
    scenes: { route: ['Route by', 'model name'], budget: ['Stop at the', 'token budget'], tools: ['Choose which', 'MCP tools pass'] },
    engine: 'An X-shaped engine, painted all over, in a dark studio. One ruby sits at its center, and a red light goes straight down from it.',
    shows: {
      route: 'A request for model-a goes through the ruby to api_a. When its line of Ruby says api_b, the next request, which is the same, goes to api_b.',
      budget: 'A line of Ruby sets the limit to 200, and a red ring goes up to it. With every answer of the model API, the tokens it has used pile up as gold rings. Beyond the limit a valve shuts, and the next request is thrown back at the intake.',
      tools: 'With the key of reader, only search and fetch open, and a call of write is refused. With that of writer, write opens too, and the same call goes through.',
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
  tools: ['"reader" => %w[search fetch]', '"writer" => %w[search fetch write]'],
};
