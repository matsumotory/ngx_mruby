# モデルAPIの中継

**開発版です。** このページは、ブランチ`next`で開発し、3.0.0のプレリリースとして公開しているngx_mruby 3.xを説明します。現在の安定版は2.7です。下のレシピとリファレンス実装のプロキシが3.0.0-beta.1と`next`で動くことを、CIで確かめています。図は、v3の計画に沿ってv3.0.0に向けて作るモデルAPIの中継を示します。図の各ステップには、現在動くか、[計画](../../proposals/v3-plan.md#agent-proxy-the-v30-use-case)のどのステップで加わるかを書いています。

このAIゲートウェイの構成では、AIアプリケーションと、それが呼び出すモデルAPIの間にnginxを置きます。扱うのはモデルAPIの通信であり、MCPツールの呼び出しやエージェント間のA2A通信ではありません。Rubyは、リクエストごとに次の3つを決めます。クライアントのキーが既知か、リクエストがどのupstreamとどのプロバイダの認証情報を使うか、`limit_conn`が数えるキーは何かです。バイトを運ぶのはnginxです。nginxはリクエストを読み、プロバイダのレスポンスを届くたびに中継し、nginx自身のモジュールの制限をかけます。このプロキシは、Anthropic Messages APIの`/v1/messages`と、OpenAI Responses APIの`/v1/responses`を、server-sent eventsのストリームのレスポンスも含めてそのまま通します。2つのAPIの間で形式の変換はしません。

<a id="implementation-status-and-the-v3-target"></a>

## 実装状況と<wbr>v3の完成像

以下の図はv3の完成予定の構成です。状態の意味を次に示します。

- `implemented`：`next`に存在します。2.7でリリース済みとは限りません。
- `planned`：合意済みの計画です。APIや実行可能な例は、まだ提供していません。
- `under-design`：詳細が未決定です。文書に構想を載せても、実装済みの契約にはなりません。

<a id="nextに実装済みリクエストの規則"></a>

### 実装済み：認証と振り分け

利用者キーの検査、キーごとの同時リクエスト制限、モデルの振り分け、認証情報の差し替えは実装済みです。[ローカルの試用](../start/README.md#モデルで転送先を選ぶ)で振り分けとキーの差し替えを試せます。以下の完全なレシピは[`agent_proxy.rb`](../../../test/t/cases/agent_proxy.rb)が検証します。

<a id="nextに実装済みストリーム中継"></a>

### 実装済み：ストリーム中継

結合テストはmock upstreamを使い、Messages APIとResponses APIのバイト列とupstreamエラーを保つ中継を確認します。実プロバイダとの相互運用や、API形式の変換を保証するものではありません。

### 実装済み：最初のバイトの期限

[`mruby_upstream_first_byte_timeout`](../../directives/README.md#mruby_upstream_first_byte_timeout)は、プロバイダのレスポンスヘッダが届くまでの時間に、`proxy_read_timeout`とは別の上限を設定します。`proxy_read_timeout`は、ストリームの最も長い休止より長くする必要があります。下のレシピのlocationは、upstreamブロックを変数で選びます。そのlocationでは、次のように書きます。

```nginx
location = /v1/messages {
    mruby_upstream_first_byte_timeout 20s;
    proxy_read_timeout 600s;
    # the handlers and the proxy_pass of the recipe
}
```

リクエストを受け付けたまま何も送らないプロバイダへの接続を、nginxは20秒で打ち切り、クライアントに504を返します。始まったストリームは、600秒まで休止できます。`proxy_next_upstream timeout non_idempotent`を書くと、nginxは504を返す代わりに、リクエストをupstreamブロックの次のサーバーへ送ります。最初のプロバイダが処理を始めていたPOSTは、二重に処理されます。[`upstream_first_byte_timeout.rb`](../../../test/t/cases/upstream_first_byte_timeout.rb)は、遅れて応答するサーバー、途中までしか送らないサーバー、応答しないサーバーを使って、このディレクティブの動作を確かめます。下のレシピと組み合わせたテストはありません。

### 実装済み：イベントのストリームから使用量を読む

[`mruby_output_event_filter`](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)は、プロバイダのストリームをCでイベントに区切り、`events=`に挙げたイベントごとに、nginxの次のフィルタがそのバイトを受け取った後でRubyを1回実行します。バイトは変えずにクライアントへ送ります。そのコードでは、`Nginx::Filter::Event#json`が、`message_start`と`message_delta`、または最後の`response.*`イベントから使用量を読みます。変数の`$mruby_event_count`、`$mruby_event_last`、`$mruby_event_first_time`は、フィルタが数えた値を、Rubyを使わずに`access_log`へ渡します。[`event_filter.rb`](../../../test/t/cases/event_filter.rb)は、mockのMessages APIとResponses APIのストリームで、この動作を確かめます。ディレクティブのリファレンスには、出力のトークン数をログに書くlocationの例があります。

### 実装済み：リファレンス実装のプロキシ

[`examples/agent-proxy`](../../../examples/agent-proxy/README.md)は、ここまでの機能を1つの設定にまとめた、Claude CodeとCodexのためのプロキシです。2つのモックのプロバイダの前で動きます。キーごとのトークンと金額の予算を共有辞書に置き、ストリームから読んだ使用量をログのハンドラが計上します。プロバイダごとのHostと認証情報を設定し、529のときは別のプロバイダへフォールバックします。キーごとに`GET /v1/models`に答え、WebSocketへのUpgradeのリクエストには400を返します。READMEは各手順を実行して出力を示します。[`agent_reference.rb`](../../../test/t/cases/agent_reference.rb)は、この例の`proxy.rb`、`tables.rb`、`nginx.conf`を2つのworkerで動かし、片方のプロバイダにはhttpsで接続します。ストリームでないレスポンスの使用量は計上しません。この例で省いたことは、[README](../../../examples/agent-proxy/README.md#what-the-example-leaves-out)に挙げています。このページのClaude CodeとCodexの設定は、それぞれのクライアントのドキュメントに沿って書いたもので、どちらのクライアントも、まだリファレンス実装のプロキシにつないで動かしてはいません。

安定版2.7の文書は現在の挙動を説明します。予定しているv3のAPIを2.7の設定へコピーしないでください。将来のAPIの例は、実装と対応するテストが入るまで、実行可能であることの証拠にはしません。

## 現在<wbr>動く<wbr>レシピ

次に示す設定は、同じレシピで、両方のAPIを処理します。プロキシの後ろには、2つのAPIのモックがあります。モックは`test/soak/mock_llm.rb`で、テストのクライアントがポート12372と12373で起動します。

- server rewriteハンドラの`agent_proxy_auth.rb`は、`Authorization`の`Bearer`か`x-api-key`から、クライアントのキーを探します。既知でないキーには401を返します。nginxは、`error_page 401 @agent_proxy_401`に従って、そのレスポンスにAPIのエラーの形式のJSONのボディを付けます。このリクエストはupstreamに届かずに終わります。
- クライアントのキーごとに数える`limit_conn`は、同時に1つのリクエストだけを許します。1つ目のレスポンスがストリームで届いている間に同じキーで送った2つ目のリクエストには、JSONのボディと`retry-after`の付いた429が返ります。この429は、どのupstreamも送らないステータス460を経由して返すので、upstream自身の429はそのまま通ります。
- accessハンドラの`agent_proxy_route.rb`は、JSONのボディの`model`を読んでupstreamブロックを選び、クライアントの認証情報の代わりにupstreamが受け取る認証情報を設定します。upstreamの無いモデルには403を返します。
- `proxy_buffering off`にした`proxy_pass`は、レスポンスを届くたびに中継します。529のようなupstreamのエラーは、ボディとともにクライアントに届きます。
- log handlerの`agent_proxy_log.rb`は、リクエストごとに、キーのidと`$upstream_status`を1行に書きます。

```sample
label: development
case: test/t/cases/agent_proxy.rb
conf: test/conf/conf.d/60-agent-proxy.conf
script: test/html/agent_proxy_auth.rb
script: test/html/agent_proxy_route.rb
script: test/html/agent_proxy_log.rb
compared: test/html/agent_proxy_auth.expected
compared: test/html/agent_proxy_route.expected
compared: test/html/agent_proxy_limit.expected
compared: test/html/agent_proxy_log.expected
```

テストのクライアントの`test/t/cases/_agent_proxy_client.rb`は、各レシピのリクエストを`/v1/messages`へ送り、値を1行に1つずつ出力します。上のファイルは、Messages APIについてケースが比べる値です。ケースは`/v1/responses`でも同じレシピを比べ、各APIの50個のデルタのストリームが1バイトも違わずに届くことも確かめます。

## Claude Codeをつなぐ

Claude Codeは、`ANTHROPIC_BASE_URL`のURLへMessages APIのリクエストを送ります。`ANTHROPIC_AUTH_TOKEN`の値はbearerのトークンとして`Authorization`に入り、`ANTHROPIC_API_KEY`の値は`x-api-key`に入ります。リファレンス実装のプロキシは、どちらのヘッダも読みます。`CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`を設定すると、Claude Codeは起動時にプロキシへ`GET /v1/models?limit=1000`を送り、idに`claude`か`anthropic`を含むモデルを`/model`に加えます。このマシンで動かすリファレンス実装のプロキシにつなぐには、`settings.json`の`env`に環境変数を書き、`model`にモデルを書きます。

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://localhost:8080",
    "ANTHROPIC_AUTH_TOKEN": "local-key-team",
    "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY": "1"
  },
  "model": "mock-claude-large"
}
```

`model`は、セッションを始めるときのモデルです。書かないと、Claude Codeは既定のClaudeのモデルで始まります。リファレンス実装のプロキシはどのキーにもそのモデルを許していないので、最初のプロンプトが403になります。プロキシのモデルは`/model`でも選べます。Claude Codeの`/status`で、使っているベースURLを確かめられます。2026-12-06に読んだClaude Codeの文書では、プロキシに次のことを求めています。

- 推論のリクエストは`/v1/messages?beta=true`へ送られます。location `= /v1/messages`はこのパスに一致し、変数を使う`proxy_pass`はクエリもそのまま送ります。
- `anthropic-version`と`anthropic-beta`は、変えずにプロバイダへ届けます。プロキシが差し替えるのは、認証情報の2つのヘッダだけです。
- モデルの検出のリクエストは3秒で打ち切られ、リダイレクトは失敗として扱われます。そのため、`/v1/models`にはプロキシ自身が答えます。
- `retry-after`は秒数として読まれます。60を超えると、Claude Codeは再試行せずにすぐエラーを表示します。予算を使い切ったときの429には`retry-after: 3600`を付けるので、Claude Codeは再試行しません。
- プロバイダのエラーは、変えずにClaude Codeへ届けます。リファレンス実装のプロキシで`proxy_intercept_errors`が受け取るのは529だけで、529はフォールバックのプロバイダへ送ります。ほかのエラーは、そのままClaude Codeへ届きます。
- `/v1/messages/count_tokens`は任意です。無い場合、Claude Codeはコンテキストの使用量を文字数から見積もります。リファレンス実装のプロキシは404を返します。
- Claude Codeは、接続を前もって確立するために`HEAD /api/hello`を送ります。プロキシは拒否してかまいません。リファレンス実装のプロキシは404を返します。

出典：[Connect Claude Code to an LLM gateway](https://code.claude.com/docs/en/llm-gateway-connect)と[Claude Code gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol)。

## Codexをつなぐ

Codexは、`config.toml`に書いたプロバイダへResponses APIのリクエストを送ります。自分で定義するプロバイダには、`base_url`と`env_key`を書きます。Codexは`base_url`に`/responses`を付けたURLへリクエストを送り、`env_key`に書いた環境変数の値を、bearerのトークンとして`Authorization`に入れます。`wire_api`に書ける値は`responses`だけです。CodexがResponses APIのWebSocketの通信を使うのは`supports_websockets = true`のときだけで、既定では使いません。リファレンス実装のプロキシが中継するのはHTTPだけです。

```toml
model = "mock-gpt"
model_provider = "ngx_mruby"

[model_providers.ngx_mruby]
name = "ngx_mruby reference proxy"
base_url = "http://localhost:8080/v1"
env_key = "NGX_MRUBY_PROXY_KEY"
wire_api = "responses"
```

上の設定で、Codexはリクエストをこのプロキシへ送ります。環境変数`NGX_MRUBY_PROXY_KEY=local-key-team`を設定してCodexを起動すると、その値がbearerのトークンとしてプロキシへ送られます。`stream_idle_timeout_ms`は、Codexがストリームの次のイベントを待つ時間で、既定は300000です。プロキシの`proxy_read_timeout`は、これより長くしてあります。Codexは、モデルの一覧を`{base_url}/models`から独自の形式で読みます。リファレンス実装のプロキシがClaude Codeのために返すModels APIの形式とは違います。このリポジトリでは、CodexもClaude Codeも、まだリファレンス実装のプロキシに対して動かしていません。上の設定は、それぞれの文書と、Codexについてはソースコードから書いたものです。

出典：Codexの[Advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced)と[Configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference)(2026-12-06に読んだもの)、およびコミット[`4a7cc49`](https://github.com/openai/codex/tree/4a7cc49a2350e06aed1fcda8125a043bc18ed36b)のソースコードです。`codex-rs/model-provider-info/src/lib.rs`の`ModelProviderInfo`(既定のベースURLの`https://api.openai.com/v1`、`env_key`、`supports_websockets`)、`codex-rs/codex-api/src/endpoint/responses.rs`と`models.rs`(パスの`/responses`と`models`)、`codex-rs/model-provider/src/auth.rs`と`bearer_auth_provider.rs`(`env_key`の環境変数の値を`Authorization: Bearer`で送ること)を読みました。

## OpenTelemetryでリクエストを追跡する

nginxの[`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)は、リクエストごとにspanをOTLP/gRPCで送り、W3Cのトレースコンテキストをプロバイダへ渡します。このモジュールは、ngx_mrubyにも例のイメージにも入っていません。実体は[nginx-otel](https://github.com/nginx/nginx-otel)の動的モジュールです。読み込むnginxをビルドしたときと同じソースの`objs`ディレクトリを指定し、同じOSの上でCMakeを使ってビルドします。nginxは`--with-compat`を付けてビルドしておく必要があります。ビルドはgRPCに依存し、nginx-otelのREADMEは、CMakeのほかに`libc-ares-dev`と`libre2-dev`をインストールする手順を挙げています。nginx.orgは、自身のnginxのパッケージ向けに`nginx-module-otel`も配布していますが、そのnginxにngx_mrubyは入っていません。

モジュールをビルドしたら、次の設定でリファレンス実装のプロキシのリクエストを追跡できます。spanの属性は、`AgentProxy.admit`と`AgentProxy.route`がアクセスのフェーズで設定する変数を読みます。

```nginx
load_module modules/ngx_otel_module.so;

http {
    otel_exporter {
        endpoint localhost:4317;
    }
    otel_service_name agent-proxy;

    server {
        otel_trace on;
        otel_trace_context propagate;
        otel_span_attr agent.client $agent_client;
        otel_span_attr gen_ai.request.model $agent_model;
        otel_span_attr agent.provider $agent_provider;
        # the rest of the server of examples/agent-proxy/nginx.conf
    }
}
```

`$otel_trace_id`を`log_format`に入れると、アクセスログの行からそのトレースをたどれます。トークンの数を設定するのはログのハンドラです。spanの属性がトークンの数を読めるかどうかは、リクエストの終わりにnginxがこのモジュールのハンドラとngx_mrubyのハンドラをどの順で動かすかによります。この順序は、このリポジトリでは試していません。このリポジトリはこのモジュールをビルドしておらず、この設定を動かすテストもありません。

## v3.0の<wbr>リクエスト

```diagram
agent-proxy-request
label: development
caption: v3.0に向けて設計するモデルAPIの中継を通るリクエストのステップと、それぞれが現在動くか、v3の計画のどのステップで加わるかを示します。
source: docs/proposals/v3-plan.md 414-454 565-583
source: test/conf/conf.d/60-agent-proxy.conf 14-111
source: examples/agent-proxy/nginx.conf 12-105
at: 048e40b21 2026-12-06
leg-now: 現在：<wbr>`next`で<wbr>動き、<wbr>`agent_proxy.rb`が<wbr>確かめる、<wbr>参照の<wbr>プロキシは<wbr>`agent_reference.rb`が<wbr>確かめる
leg-later: 後の<wbr>ステップ：<wbr>v3の<wbr>計画で<wbr>加わる

key: 現在：<wbr>server rewriteハンドラが<wbr>クライアントの<wbr>キーを<wbr>確かめる。<wbr>既知でない<wbr>キーには<wbr>JSONの<wbr>ボディの<wbr>401
limit: 現在：<wbr>クライアントの<wbr>キーごとの<wbr>`limit_conn`。<wbr>同じ<wbr>キーの<wbr>2つ目の<wbr>ストリームには<wbr>429
route: 現在：<wbr>accessハンドラが<wbr>ボディの<wbr>`model`で<wbr>振り分け、<wbr>認証情報を<wbr>差し替える。<wbr>既知でない<wbr>モデルには<wbr>403
budget: 現在：<wbr>参照の<wbr>プロキシが<wbr>共有辞書で<wbr>キーの<wbr>トークンと<wbr>金額の<wbr>予算を<wbr>確かめる。<wbr>`body_json`が<wbr>Cで<wbr>`model`を<wbr>読む
upstream: 現在：<wbr>`proxy_pass`が、<wbr>選んだ<wbr>upstreamへ、<wbr>プロバイダの<wbr>認証情報で<wbr>リクエストを<wbr>中継する
overloaded: 現在：<wbr>upstreamの<wbr>529は、<wbr>ボディとともに<wbr>クライアントに<wbr>届く
fallback: 現在：<wbr>参照の<wbr>プロキシが<wbr>プロバイダごとに<wbr>Hostと<wbr>SNIを<wbr>設定し、<wbr>529の<wbr>ときは<wbr>`error_page 529 = @name`で<wbr>別の<wbr>プロバイダへ<wbr>送る
```

## v3.0の<wbr>ストリームの<wbr>レスポンス

```diagram
agent-proxy-stream
label: development
caption: v3.0に向けて設計するモデルAPIの中継がストリームのレスポンスをどう中継し、使用量をどう計上するかを、各ステップが現在動くか、v3の計画のどのステップで加わるかとともに示します。
source: docs/proposals/v3-plan.md 414-454 565-583
source: test/conf/conf.d/60-agent-proxy.conf 44-55
source: examples/agent-proxy/nginx.conf 57-83
at: 048e40b21 2026-12-06
leg-now: 現在：<wbr>`next`で<wbr>動き、<wbr>項目に<wbr>書いた<wbr>テストが<wbr>確かめる、<wbr>参照の<wbr>プロキシは<wbr>`agent_reference.rb`が<wbr>確かめる
leg-later: 後の<wbr>ステップ：<wbr>v3の<wbr>計画で<wbr>加わる

deadline: 現在：<wbr>最初の<wbr>バイトの<wbr>期限で、<wbr>ヘッダを<wbr>送らない<wbr>プロバイダを<wbr>打ち切る。<wbr>`upstream_first_byte_timeout.rb`が<wbr>確かめる
relay: 現在：<wbr>nginxが<wbr>プロバイダの<wbr>イベントを<wbr>届くたびに<wbr>変えずに<wbr>中継する。<wbr>`agent_proxy.rb`が<wbr>確かめる
frame: 現在：<wbr>イベントフィルタが<wbr>Cで<wbr>イベントを<wbr>区切り、<wbr>一覧の<wbr>イベントごとに<wbr>Rubyを<wbr>1回<wbr>呼ぶ。<wbr>`event_filter.rb`が<wbr>確かめる
usage: 現在：<wbr>Rubyが<wbr>`message_start`と<wbr>`message_delta`か、<wbr>最後の<wbr>`response.*`から<wbr>使用量を<wbr>読む。<wbr>`event_filter.rb`が<wbr>確かめる
charge: 現在：<wbr>参照の<wbr>プロキシが<wbr>キーの<wbr>カウンタに<wbr>計上する
log: 現在：<wbr>mrubyの<wbr>log handlerが<wbr>`access_log`の<wbr>前に<wbr>動く。<wbr>`log_before_access_log.rb`が<wbr>確かめる
cost: 現在：<wbr>参照の<wbr>プロキシが<wbr>`access_log`に<wbr>トークンと<wbr>費用を<wbr>書く
```

## v3.0の<wbr>エンドポイント

```diagram
agent-proxy-endpoints
label: development
caption: v3.0に向けて設計するモデルAPIの中継が自分で答えるもの、そのまま通すもの、拒否するものを、リクエストの種類ごとに示します。現在動くか、v3の計画のどのステップで加わるかも示します。
source: docs/proposals/v3-plan.md 431-454
source: test/conf/conf.d/60-agent-proxy.conf 93-110
source: examples/agent-proxy/nginx.conf 85-114
at: 048e40b21 2026-12-06
leg-now: 現在：<wbr>`next`で<wbr>動き、<wbr>`agent_proxy.rb`か<wbr>項目に<wbr>書いた<wbr>テストが<wbr>確かめる、<wbr>参照の<wbr>プロキシは<wbr>`agent_reference.rb`が<wbr>確かめる
leg-later: 後の<wbr>ステップ：<wbr>v3の<wbr>計画で<wbr>加わる

own-errors: 現在：<wbr>プロキシが<wbr>401と<wbr>429を<wbr>JSONの<wbr>ボディで<wbr>自分で<wbr>返し、<wbr>403を<wbr>nginxの<wbr>エラーページで<wbr>返す
models: 現在：<wbr>クライアントの<wbr>モデルの<wbr>許可リストから<wbr>答える<wbr>`GET /v1/models`と、<wbr>最初の<wbr>バイトの<wbr>期限を<wbr>過ぎたときの<wbr>504<wbr>(`upstream_first_byte_timeout.rb`)
pass: 現在：<wbr>`POST /v1/messages`と<wbr>`POST /v1/responses`は、<wbr>ストリームも<wbr>含めて<wbr>そのまま<wbr>通る
upstream-errors: 現在：<wbr>upstreamの<wbr>エラーは、<wbr>ボディとともに<wbr>クライアントに<wbr>届く
upgrade: 現在：<wbr>参照の<wbr>プロキシは、<wbr>Responses APIの<wbr>WebSocketへの<wbr>`Upgrade`の<wbr>リクエストを<wbr>400で<wbr>拒否する
```

モデルAPIの中継の計画、プロトコルの範囲、ステップの順は、v3の計画の[Agent proxy: the v3.0 use case](../../proposals/v3-plan.md#agent-proxy-the-v30-use-case)にあります。計画した機能のサンプルは、その機能とテストがマージされたときにこのページに載ります。

## リクエスト<wbr>あたりの<wbr>コスト

perfのレーンの`test/perf/compare.sh`は、nginxがリクエストごとに実行する命令の数を、callgrindで数えます。`test/soak/handlers/`にあるレーンのハンドラの`agent_auth.rb`と`agent_route.rb`は、レーン自身の設定で、上のレシピと同じようにクライアントのキーを探し、ボディの`model`で振り分けます。測った日は2026年10月14日です。条件は、`PERF_N=20000`、nginx 1.31.6、aarch64のUbuntu 22.04のコンテナです。測ったのは、`next`のコミット`bc2488a`のツリーに、#561のmruby 4.0.0を入れたものです。結果を次に示します。

| 測った処理 | リクエストあたりの命令の数。括弧の中はGCを除いた数 |
|---|---|
| server rewriteハンドラでの認証の確認。Rubyなしで2 KBのPOSTをプロキシしたときと比べた増分 | 25,276 (23,305) |
| 2 KBのボディの`JSON.parse`と`model`での振り分け。Rubyを使わない同じプロキシと比べた増分 | 85,228 (82,097) |

各シナリオは、[性能の比較に入れたエージェントプロキシのシナリオ](../../test/README.md#agent-proxy-scenarios-in-the-comparison)にあります。
