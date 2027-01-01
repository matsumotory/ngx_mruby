// Describe the task at a stable route. An introductory paragraph may be
// a version warning, and generated references often start with a table.
import { noteVersion, repoTags } from '../../scripts/lib/release-notes.mjs';
import { repoDir, SITE_VERSION } from '../../scripts/lib/site.mjs';

const topics = {
  '': [
    'Install the nginx module and write Ruby handlers for HTTP requests, response filters and TCP or UDP sessions.',
    'nginxにmrubyを組み込み、HTTPの処理、レスポンスのフィルタ、TCPとUDPのハンドラをRubyで書く方法を紹介します。',
  ],
  docs: [
    'Start with a local nginx example, configure a model API proxy, or look up directives, Ruby methods and build options.',
    'nginxに組み込んだRubyでリクエストを処理するための入門、モデルAPIの中継例、ディレクティブとRuby APIのリファレンスです。',
  ],
  start: [
    'Run nginx in Docker, change a Ruby routing rule and check the upstream in the access log using local mock APIs.',
    'Dockerでnginxを起動し、Rubyの設定でモデルの転送先を変えます。手元のモックとアクセスログで結果を確認できます。',
  ],
  'guides/install': [
    'Check nginx build requirements, compile from source or load ngx_mruby as a dynamic module.',
    'nginxのビルドに必要な環境を確認し、ソースから組み込む方法と動的モジュールとして読み込む方法を選べます。',
  ],
  'guides/agent-proxy': [
    'Proxy the Anthropic Messages API and OpenAI Responses API with nginx. Test client keys, model routing and streamed token usage with Docker.',
    'nginxでAnthropic Messages APIとOpenAI Responses APIを中継し、キーの認証、モデルの振り分け、トークン数の記録をDockerで試せます。',
  ],
  'guides/proxy-examples': [
    'Follow the nginx configuration and Ruby handlers that select an upstream, read streamed usage and charge a client key.',
    'モデル名で転送先を選び、ストリームから使用量を読み、キーごとに集計するnginxの設定とRubyのコードを紹介します。',
  ],
  'guides/access-control': ['Reject clients from an address list in a Ruby access handler.', 'Rubyのaccessハンドラで接続元をリストと照合し、アクセスを拒否します。'],
  'guides/access-log': ['Write values selected by a Ruby handler to the nginx access log.', 'Rubyのハンドラで決めた値をnginxのアクセスログに記録します。'],
  'guides/body-filter': ['Modify an HTTP response body in Ruby before nginx sends it to the client.', 'nginxがクライアントに送る前に、Rubyでレスポンスボディを書き換えます。'],
  'guides/body-json': ['Read a JSON field in nginx without decoding the entire request into Ruby objects.', 'JSONのリクエストボディを丸ごとRubyの値に変換せず、必要な項目だけを取り出します。'],
  'guides/body-reader': ['Read an entire response body in Ruby, including chunked responses.', 'チャンクに分かれたレスポンスも含め、受信が終わった時点でボディ全体を読みます。'],
  'guides/certificate-lookup': ['Select a TLS certificate from the server name in the client handshake.', 'TLSハンドシェイクでクライアントが送ったサーバー名に合わせて証明書を選びます。'],
  'guides/edge-control': ['Check which AI gateway and site access policies work today and which are planned.', 'AIゲートウェイとサイトのアクセス制御について、利用できる機能と計画中の機能を確認できます。'],
  'guides/event-filter': ['Read token usage from server-sent events while nginx relays a model response.', 'nginxがモデルの応答を中継する間に、SSEのイベントからトークン数を読み取ります。'],
  'guides/event-guardrail': ['Mask a value in a streamed response, or end the stream at a refused word, before the client gets the event.', 'クライアントに届く前に、ストリーミングのレスポンスの値を伏せたり、禁止した語でストリームを終えたりします。'],
  'guides/first-byte-deadline': ['Set a timeout for an upstream to start responding, independently of gaps in a stream.', 'ストリームの途中で通信が途切れる時間とは別に、転送先が応答を始めるまでの時間を制限します。'],
  'guides/http-api': ['Call an HTTP API from a Ruby handler with a method, a body and headers of its own, such as token introspection.', 'Rubyのハンドラから、メソッド、ボディ、ヘッダを決めてHTTPのAPIを呼びます。トークンイントロスペクションを例に説明します。'],
  'guides/mcp-gateway': ['Check MCP headers, limit calls per caller and tool, cache tools/list and log each call in front of an MCP service.', 'MCPのサービスの前で、ヘッダを照合し、呼ぶ側とツールごとの回数を制限し、tools/listをキャッシュし、呼び出しをログに残します。'],
  'guides/mcp-tool-authorization': ['Decide which tenant may call which MCP tool, refuse a switch of tenant and stop a tool whose definition changed, in front of MCP servers.', 'MCPサーバーの前で、テナントごとに呼べるツールを判断し、別のテナントの指定を拒否し、定義が変わったツールを止めます。'],
  'guides/mcp-tool-profiles': ['Show each client of one MCP service the tools of its profile only, and refuse the calls of other tools, by the route or the access token.', '1つのMCPのサービスのツールを、ルートかアクセストークンで決めるプロファイルごとに一覧に載せ、それ以外の呼び出しを拒否します。'],
  'guides/verify-tokens': ['Verify the signature, the issuer and the audience of a JWT access token in a Ruby access handler, with the public keys of the issuer.', 'JWTのアクセストークンの署名、発行元、audienceを、発行元の公開鍵を使ってRubyのaccessハンドラで検証します。'],
  'guides/observability': ['Trace nginx requests with OpenTelemetry and record token counts on a request span.', 'OpenTelemetryでnginxの処理を追跡し、リクエストのspanにトークン数を記録します。'],
  'guides/pattern-matching': ['Route requests using pattern matching in mruby 4.1.', 'mruby 4.1のパターンマッチを使って、nginxで受け取ったリクエストを振り分けます。'],
  'guides/rate-limit': ['Limit requests per API key and count requests across nginx workers.', 'APIキーごとにリクエスト数を制限し、複数のnginxワーカーでリクエスト数を集計します。'],
  'guides/routing': ['Select a backend from request data using Ruby in nginx.', 'リクエストの情報をRubyで読み、nginxが転送するバックエンドを選びます。'],
  'guides/signed-agents': ['Verify the signature of a crawler or an agent (Web Bot Auth) in a Ruby handler, and give each agent a request limit of its own.', 'クローラーやエージェントがリクエストに付けた署名(Web Bot Auth)をRubyのハンドラで検証し、エージェントごとにリクエスト数を制限します。'],
  'guides/subrequest': ['Use a response from another nginx location in a Ruby content handler.', 'Rubyのcontentハンドラで別のlocationにサブリクエストを送り、その結果から応答を作ります。'],
  'guides/tcp': ['Check a TCP client in Ruby before proxying a connection with nginx.', 'nginxでTCP接続を中継する前に、Rubyで接続元を確認します。'],
  'guides/upstream-headers': ['Control the request headers nginx sends to an upstream server.', 'nginxから転送先へ送るリクエストヘッダをRubyで設定します。'],
  'guides/use-cases': ['Browse nginx configuration examples and the prerequisites for each use case.', '用途別にnginxの設定例と、実行に必要なライブラリやサービスを確認できます。'],
  'reference/directives': ['Look up nginx directives, their syntax, allowed contexts and the request phases where Ruby runs.', 'nginxディレクティブの書式、設定できる場所、Rubyを実行するフェーズを調べられます。'],
  'reference/ruby': ['Look up Ruby classes and methods available to nginx handlers and filters.', 'nginxのハンドラとフィルタで使えるRubyのクラスとメソッドを調べられます。'],
  'reference/build': ['Check configure options, included mrbgems and the layout of the nginx build.', 'configureのオプション、組み込まれるmrbgem、nginxのビルド構成を確認できます。'],
  concepts: ['Learn how nginx runs Ruby handlers, shares state and resumes asynchronous work.', 'nginxがRubyのハンドラを実行する順序、状態の共有範囲、非同期処理の仕組みを解説します。'],
  'concepts/async': ['See how nginx timers and subrequests resume Ruby code without blocking a worker.', 'ワーカーを止めずにnginxのタイマーやサブリクエストを待ち、Rubyの処理を再開する仕組みを解説します。'],
  'concepts/filters': ['Check when response headers and body chunks reach Ruby filters.', 'レスポンスのヘッダとボディがRubyのフィルタに渡るタイミングと、変更できる範囲を確認できます。'],
  'concepts/lifetimes': ['Distinguish the Ruby state shared by an nginx worker from data that belongs to one request.', 'nginxのワーカー内で共有するRubyの状態と、リクエストごとに保持するデータの違いを解説します。'],
  'concepts/request-phases': ['Follow the order of nginx request phases and the Ruby handlers that run in each.', 'nginxのリクエスト処理の順序と、各フェーズで実行するRubyハンドラを確認できます。'],
  glossary: ['Look up terms for models, agents, APIs and gateway protocols.', 'モデル、エージェント、API、ゲートウェイの通信に関する用語を調べられます。'],
  releases: ['Find release notes, behavior changes and upgrade instructions by version.', 'リリースごとの変更点とアップグレードに必要な作業を確認できます。'],
  'releases/migration': ['Review the changes to nginx configuration and Ruby code when moving from v2 to v3.', 'v2系からv3系に移行するときに必要なnginxの設定とRubyコードの変更点を確認できます。'],
  security: ['Check supported versions and how to report a security issue privately.', 'サポート対象のバージョンと、セキュリティ上の問題を非公開で報告する方法を確認できます。'],
  'security/trust-boundary': ['Check which inputs the module validates and which checks belong in a Ruby script.', 'モジュールが検証する入力と、Rubyスクリプトで検証する入力の違いを解説します。'],
  contributing: ['Learn how to propose a change, test it and submit a pull request.', '変更を提案し、テストを実行してプルリクエストを作成する手順を紹介します。'],
  'contributing/development': ['Review branch policy, development workflow and release procedures.', 'ブランチの運用、開発の流れ、リリースの手順を確認できます。'],
  'contributing/handoff': ['Track the current state, the work in progress and upcoming changes.', '現在の状態、進行中の作業、今後の予定を確認できます。'],
  'contributing/test': ['Build the test nginx, run integration tests and add new cases.', 'テスト用のnginxをビルドして結合テストを実行し、テストケースを追加する方法を紹介します。'],
};

const tags = new Set(repoTags(repoDir));
export function describe(route) {
  const { description, title } = route.entry.data;
  if (description) return description;
  const ja = route.locale === 'ja';
  const key = route.id.replace(/^ja(\/|$)/, '');
  const version = noteVersion(key);
  if (version) {
    const published = tags.has(version);
    const edition = SITE_VERSION === 2 ? (ja ? 'v2系の文書。' : 'Stable v2 documentation. ') : '';
    return ja
      ? `${edition}ngx_mruby ${version}の${published ? 'リリースノート' : 'リリースノート（未リリース）'}。更新前に確認する挙動の変更、修正内容、ビルドとテストの変更点をまとめています。`
      : `${edition}Release notes for ngx_mruby ${version}${published ? '' : ' (unreleased)'}. Check behavior changes, fixes and build updates before upgrading.`;
  }
  const text = topics[key]?.[ja ? 1 : 0] ?? title;
  const fallback = route.isFallback ? '本文は英語です。' : '';
  return ja ? `ngx_mruby v${SITE_VERSION}系のドキュメント。${text}${fallback}` : `ngx_mruby v${SITE_VERSION} documentation. ${text}`;
}
