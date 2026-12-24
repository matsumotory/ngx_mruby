// Every word of the home pages (site/DESIGN.md, "The words of the home
// page"). check-home.mjs and check-home-interaction.mjs hold the number of
// characters and links. Nothing here explains a picture: a picture that
// needs a sentence is redrawn. A | is a place where a line may break.
import { SITE_URL } from '../../scripts/lib/site.mjs';

export const HOME = {
  ja: {
    title: ['nginxで動く', 'AIゲートウェイ'],
    prompt: `${SITE_URL}/ja/llms.txt を|読んで、|ngx_mrubyを|使うのを|手伝って。|手元で試す、|設定を書く、|v2系から移る、|のどれかを|先に聞いて。|実行や|変更の前に、|内容を見せて。`,
    copy: '導入プロンプトをコピー', copied: 'コピーしました', failed: 'コピー失敗', select: 'コピーできません。選んだ文を写してください',
    docker: 'Dockerで試す', copyCommand: 'コマンドをコピー',
    next: '次はリクエストを送る', nextAnchor: 'リクエストを送る',
    // The section of a guide that the heading of each scene opens.
    guides: { route: '/guides/proxy-examples/#1-モデル名で転送先を選ぶ', budget: '/guides/proxy-examples/#3-使用量をキーに加算する', tools: '/guides/mcp-tool-authorization/' },
    scenes: { route: ['モデルで', '振り分ける'], budget: ['トークンの', '予算で止める'], tools: ['MCPのツールを', '選んで通す'] },
    app: 'AIアプリ', agent: 'エージェント', model: 'モデルAPI', mcp: 'MCP',
    // What each picture shows, for a screen reader.
    hero: 'たくさんのAIアプリとエージェントからのリクエストが、もつれたままnginxに入り、中にあるRubyの赤い輪を通って整い、モデルAPIとMCPの2つへ分かれて届く。輪を通れなかった1つは、403を持ってエージェントに戻る。',
    route: 'モデルAのリクエストはAへ、モデルBのリクエストはBへ、Rubyの輪を通って届く。モデルCのリクエストは403で戻る。',
    budget: 'モデルAPIから戻る答えのトークンが、Rubyの輪で数えられて器に積もる。器の縁を超えると、次のリクエストは429で戻る。',
    tools: '1つのエージェントから2つのツールの呼び出しが出る。search_documentsはRubyの輪を通ってMCPサーバーへ届き、write_noteは403で戻る。',
  },
  en: {
    title: ['An AI gateway', 'built on nginx'],
    prompt: `Read ${SITE_URL}/llms.txt and help me use ngx_mruby. First ask me which one: try it locally, write a configuration, or move from v2. Show me what you will do before you run or change anything.`,
    copy: 'Copy setup prompt', copied: 'Copied', failed: 'Failed', select: 'Could not copy. Copy the selected text.',
    docker: 'Try with Docker', copyCommand: 'Copy command',
    next: 'Next: send a request', nextAnchor: 'send-a-request',
    guides: { route: '/guides/proxy-examples/#1-route-by-model-name', budget: '/guides/proxy-examples/#3-charge-usage-to-the-key', tools: '/guides/mcp-tool-authorization/' },
    scenes: { route: ['Route', 'by model'], budget: ['Stop at the', 'token budget'], tools: ['Choose which', 'MCP tools pass'] },
    app: 'AI app', agent: 'Agent', model: 'Model API', mcp: 'MCP',
    hero: 'Requests from many AI apps and agents enter nginx in a tangle. Inside, they pass the red ring, Ruby, and leave in order for two places, the model API and MCP. One request that may not pass returns to the agent with 403.',
    route: 'The request for model A reaches A and the request for model B reaches B through the Ruby ring. The request for model C returns with 403.',
    budget: 'Tokens of the answers that come back from the model API are counted at the Ruby ring and pile up in a container. Once they pass its rim, the next request returns with 429.',
    tools: 'One agent sends two tool calls. search_documents passes the Ruby ring and reaches the MCP server. write_note returns with 403.',
  },
};

// One command, on three lines. The && ends a line, because a reader who
// copies the text by hand gets the line breaks, and a shell reads on after
// a line that ends with && but not before one that starts with it.
export const COMMAND = [
  'git clone --branch next https://github.com/matsumotory/ngx_mruby.git &&',
  'cd ngx_mruby/examples/agent-proxy &&',
  'docker compose up --build --wait',
];
