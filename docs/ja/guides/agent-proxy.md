# モデルAPIの中継

AIアプリケーションとモデルAPIの間にnginxを置き、Rubyでクライアントのキーを確認して転送先を選びます。まずは手元でプロキシを動かし、リクエストがどこに届いたか、トークンをいくつ使ったかをログで確かめます。

この例は開発中のv3系が対象です。Anthropic Messages APIとOpenAI Responses APIを、それぞれ元の形式で中継します。MCPツールの呼び出しとエージェント間のA2A通信は対象外です。

## リファレンス<wbr>実装の<wbr>プロキシを<wbr>動かす

[`examples/agent-proxy`](../../../examples/agent-proxy/README.md)には、プロキシと3つのモックが入っています。GitとDocker Composeで起動します。プロバイダのアカウントは不要です。

```sh
git clone --depth 1 --branch next https://github.com/matsumotory/ngx_mruby.git
cd ngx_mruby/examples/agent-proxy
docker compose up --build --wait
```

### リクエストを送る

起動済みならここから始めます。`examples/agent-proxy`で次のコマンドを実行し、Messages APIのモックにリクエストを送ってログを確認します。

```sh
curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-1' -H 'x-mock-events: 2' --data-binary @message.json
docker compose logs --no-log-prefix nginx | grep '"req-1"'
```

最後のコマンドは、プロキシがこのリクエストについて書いたログの行を表示します。行には、キーに対応するクライアントの名前、モデル、プロバイダ、トークン数、100万分の1ドル単位の金額が入っています。

```json
{"id":"req-1","client":"team","model":"mock-claude-large","provider":"a","status":200,"upstream_status":"200","input_tokens":"31","output_tokens":"2","micro_usd":"123"}
```

### nginxとRubyの役割

nginxは`/v1/messages`と`/v1/responses`のレスポンスを、ストリームのイベントが届くたびに中継します。Rubyはプロバイダの認証情報を選びます。

この例の`nginx.conf`では、リクエストの各段階でRubyのコードを呼びます。accessハンドラの`AgentProxy.admit`は、キー、ボディの`model`、キーの予算を確かめて、プロバイダを選びます。ストリームが流れる間は、イベントフィルタが、使用量を含む`message_start`、`message_delta`、最後の`response.*`のイベントを`AgentProxy.read_usage`に渡します。ストリームでないレスポンスでは、`mruby_output_body_reader_code`が、レスポンスの終わりに`AgentProxy.read_answer`を呼び、ボディから使用量を読みます。`access_log`が行を書く前に、logハンドラの`AgentProxy.charge`が使用量をキーに計上します。

```nginx
mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';

proxy_set_header x-api-key $agent_upstream_api_key;
proxy_set_header Authorization $agent_upstream_authorization;
proxy_set_header Accept-Encoding "";
```

`mruby_output_event_filter_code`も`mruby_output_body_reader_code`も、圧縮されたレスポンスをデコードしません。このため、プロキシはリクエストをプロバイダへ送る前に`Accept-Encoding`を消します。`tables.rb`には、キー、モデル、プロバイダを書きます。モデルごとに、APIのパス、プロバイダ、最初のプロバイダが529を返したときにリクエストを送り直す同じAPIの別のプロバイダ、入力と出力とプロンプトキャッシュのトークンの価格を書きます。

```ruby
MODELS = {
  'mock-claude-large' => {
    'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'c',
    'prices' => {
      'input' => 3_000_000, 'output' => 15_000_000, 'cache_write' => 3_750_000,
      'cache_write_long' => 6_000_000, 'cache_read' => 300_000
    },
    'display_name' => 'Mock Claude Large', 'created_at' => '2026-12-01T00:00:00Z'
  },
  # the other models
}
```

例のREADMEには、すべての手順のコマンドと、その出力を載せています。キャッシュのトークン、予算を超えたキー、529のフォールバック、プロキシ自身が返すエラーの手順があります。[`agent_reference.rb`](../../../test/t/cases/agent_reference.rb)は、例と同じ設定ファイルを2つのワーカープロセスで動かし、2つのプロバイダにはhttpsで接続します。

プロキシと次のレシピはv3.0.0-rc.1と`next`で動作を確認しています。後半の図では、[v3系の計画](../../proposals/v3-plan.md#agent-proxy-the-v3-use-case)にある中継処理を順にたどります。

## 現在<wbr>動く<wbr>レシピ

下のレシピは、リファレンス実装のプロキシより小さい設定です。各レシピは、結合テストの`agent_proxy.rb`で確かめています。キーをserver rewriteハンドラで確かめ、キーごとの同時のストリームを`limit_conn`で制限します。予算とフォールバックはありません。この設定は、同じレシピで両方のAPIを処理します。プロキシの後ろには、2つのAPIのモックがあります。モックは`test/soak/mock_llm.rb`で、テストのクライアントがポート12372と12373で起動します。

- server rewriteハンドラの`agent_proxy_auth.rb`は、`Authorization`の`Bearer`か`x-api-key`から、クライアントのキーを探します。登録されていないキーには401を返します。nginxは、`error_page 401 @agent_proxy_401`に従って、そのレスポンスにAPIのエラーの形式のJSONのボディを付けます。このリクエストはupstreamに届かずに終わります。
- クライアントのキーごとに数える`limit_conn`は、同時に1つのリクエストだけを許します。1つ目のレスポンスがストリームで届いている間に同じキーで送った2つ目のリクエストには、JSONのボディと`retry-after`の付いた429が返ります。この429は、どのupstreamも送らないステータス460を経由して返すので、upstream自身の429はそのまま通ります。
- accessハンドラの`agent_proxy_route.rb`は、JSONのボディの`model`を読んでupstreamブロックを選び、クライアントの認証情報の代わりにupstreamが受け取る認証情報を設定します。upstreamの無いモデルには403を返します。正しいJSONではないボディと、`model`が2回現れるか、大文字と小文字の違う形でも現れるボディには、400を返します。理由は[JSONボディから値を読む](body-json.md)にあります。
- `proxy_buffering off`にした`proxy_pass`は、レスポンスを届くたびに中継します。529のようなupstreamのエラーも、ボディとともにそのままクライアントに届きます。
- logハンドラの`agent_proxy_log.rb`は、リクエストごとに、キーのidと`$upstream_status`を1行に書きます。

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

テストのクライアントの`test/t/cases/_agent_proxy_client.rb`は、各レシピのリクエストを`/v1/messages`へ送り、値を1行に1つずつ出力します。上の`.expected`のファイルには、Messages APIで比べる値が入っています。結合テストは`/v1/responses`でも同じレシピの値を比べ、各APIの50個のデルタのストリームが1バイトも違わずに届くことも確かめます。

<a id="implementation-status-and-the-v3-target"></a>

<a id="実装状況とv3の完成像"></a>

## 実装状況と<wbr>v3系の完成像

ここで紹介する機能とプロキシの構成は、開発ブランチの`next`で利用できます。

v3系で完成する予定の構成の図は、このページの後半にある3つの節、[v3系のリクエスト](#v3系のリクエスト)、[v3系のストリームのレスポンス](#v3系のストリームのレスポンス)、[v3系のエンドポイント](#v3系のエンドポイント)にあります。状態の意味を次に示します。

- `implemented`：`next`に存在します。v2系でリリース済みとは限りません。
- `planned`：合意済みの計画です。APIや実行可能な例は、まだ提供していません。
- `under-design`：詳細が未決定です。文書に構想を載せても、実装済みの契約にはなりません。

<a id="nextに実装済みリクエストの規則"></a>

<a id="実装済み認証と振り分け"></a>

### 認証と振り分け

利用者キーの検査、キーごとの同時リクエスト制限、モデルの振り分け、認証情報の差し替えは実装済みです。[ローカルの試用](../start/README.md#モデルで転送先を選ぶ)で振り分けとキーの差し替えを試せます。上の完全なレシピは、[`agent_proxy.rb`](../../../test/t/cases/agent_proxy.rb)で確かめています。

<a id="nextに実装済みストリーム中継"></a>

<a id="実装済みストリーム中継"></a>

### ストリーム中継

結合テストでは、upstreamにモックを置いて、Messages APIとResponses APIのバイト列とupstreamのエラーを変えずに中継することを確かめています。このテストでは、プロバイダの実際のAPIとつないだ動作は確かめていません。このプロキシは、API形式の変換をしません。

<a id="実装済みレスポンスの最初のバイトまでのタイムアウト"></a>

### 応答開始の制限時間

[`mruby_upstream_first_byte_timeout`](../../directives/README.md#mruby_upstream_first_byte_timeout)は、プロバイダのレスポンスヘッダが届くまでの時間に、`proxy_read_timeout`とは別の上限を設定します。`proxy_read_timeout`は、ストリームの最も長い休止より長くする必要があります。上のレシピのlocationは、upstreamブロックを変数で選びます。そのlocationでは、次のように書きます。

```nginx
location = /v1/messages {
    mruby_upstream_first_byte_timeout 20s;
    proxy_read_timeout 600s;
    # the handlers and the proxy_pass of the recipe
}
```

リクエストを受け付けたまま何も送らないプロバイダへの接続を、nginxは20秒で打ち切り、クライアントに504を返します。始まったストリームは、600秒まで休止できます。`proxy_next_upstream timeout non_idempotent`を書くと、nginxは504を返す代わりに、リクエストをupstreamブロックの次のサーバーへ送ります。このとき、最初のプロバイダがすでに処理を始めていると、同じPOSTが2回処理されます。このディレクティブの動作は、[`upstream_first_byte_timeout.rb`](../../../test/t/cases/upstream_first_byte_timeout.rb)で、遅れて応答するサーバー、途中までしか送らないサーバー、応答しないサーバーを使って確かめています。上のレシピと組み合わせたテストはありません。

<a id="実装済みイベントのストリームから使用量を読む"></a>

### 使用量の読み取り

[`mruby_output_event_filter`](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)は、プロバイダのストリームをCでイベントに区切り、`events=`に挙げたイベントごとに、そのイベントのバイトを次のフィルタへ渡した後で、Rubyのコードを1回実行します。バイトは変えずにクライアントへ送ります。そのコードでは、`Nginx::Filter::Event#json`が、`message_start`と`message_delta`、または最後の`response.*`イベントから使用量を読みます。フィルタが数えた値は変数の`$mruby_event_count`、`$mruby_event_last`、`$mruby_event_first_time`に入るので、Rubyを使わずに`access_log`に書けます。この動作は、[`event_filter.rb`](../../../test/t/cases/event_filter.rb)で、モックが返すMessages APIとResponses APIのストリームを使って確かめています。ディレクティブのリファレンスには、出力のトークン数をログに書くlocationの例があります。フィルタは`Content-Encoding`をデコードしません。ストリームを圧縮するプロバイダの前のlocationでは、`Accept-Encoding`を消します。

<a id="実装済みリファレンス実装のプロキシ"></a>

### プロキシの構成

[リファレンス実装のプロキシ](#リファレンス実装のプロキシを動かす)は、ここまでの機能を1つの設定にまとめた、Claude CodeとCodexのためのプロキシです。キーごとのトークンと金額の予算をshared dictに記録します。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。レスポンスから読んだ使用量は、プロンプトキャッシュのトークンも含めて、logハンドラがキーに計上します。プロキシは、プロバイダごとのHostと認証情報を設定し、529のときはMessages APIの別のプロバイダへフォールバックします。キーごとに`GET /v1/models`に答え、WebSocketへのUpgradeのリクエストと、Responses APIの`background: true`のリクエストには400を返します。`background: true`のレスポンスは、処理が終わる前に、使用量の無いまま返るので、キーに計上できません。使用量は、ストリームではイベントから、ストリームでないレスポンスではJSONから読みます。使用量のイベントが届く前にクライアントが切断したストリームなど、使用量を読めないレスポンスには、見積もった使用量を計上します。この例で省いたことは、[英語のREADME](../../../examples/agent-proxy/README.md#what-the-example-leaves-out)に挙げています。

2026年12月7日に、Claude Code 2.1.221とCodex CLI 0.174.0を、Anthropic APIとOpenAI APIをプロバイダにしたリファレンス実装のプロキシにつないで動かしました。どちらのクライアントも、下の設定で動きました。この試験で、リファレンス実装のプロキシの不具合が2つ見つかり、今は直っています。2つの不具合は、プロンプトキャッシュのトークンを数えていなかったことと、プロバイダが圧縮したストリームのイベントを読めていなかったことです。2026年12月8日に、直した後のプロキシに、同じ方法でClaude Code、Codex、curlをつないで動かしました。クライアントは`Accept-Encoding`で圧縮を受け付けると伝えましたが、どのストリームも圧縮されずにクライアントへ届き、プロキシはその使用量を計上しました。プロキシは、Messages APIでキャッシュへ書き込んだトークンとキャッシュから読んだトークンを、Claude Codeが記録した使用量と同じ数だけ計上しました。Responses APIでキャッシュへ書き込んだトークンも、Codexが記録した数と同じだけ計上しました。Responses APIのキャッシュの読み出しは、実際のクライアントでは観測していないので、モックを使うテストで確かめています。

安定版のv2系の文書は現在の挙動を説明します。予定しているv3系のAPIをv2系の設定へコピーしないでください。将来のAPIの例は、実装と対応するテストが入るまで、実行可能であることの証拠にはしません。

## このような<wbr>プロキシに<wbr>関わる<wbr>プロバイダの<wbr>規約

リファレンス実装のプロキシは、運用者の認証情報を付けて、各リクエストをプロバイダへ送ります。チームのメンバーが使い始める前に、運用の形を各プロバイダの規約と照らし合わせてください。次の各項目は、後に挙げる規約と文書を2026年12月7日に読んでまとめたものです。これらの項目は法的な助言ではありません。また、規約は変わることがあります。

- プロキシがプロバイダへ送る認証情報は、運用者自身の組織のAPIキーです。Claude ConsoleのAPIキーか、OpenAI APIのprojectのキーを使い、サブスクリプションのトークンは使いません。このキーはサーバーの中だけに置き、組織のメンバーにも渡しません。
- 各クライアントには、プロキシのキーを設定します。Claude Codeでは`ANTHROPIC_AUTH_TOKEN`か`ANTHROPIC_API_KEY`に設定します。設定しないと、Claude Codeは保存済みのclaude.aiのサインインのトークンをプロキシへ送ります。リファレンス実装のプロキシは、`tables.rb`に無いトークンに401を返し、そのトークンをログに書きません。401を返すのは、この例で選んだ動作です。Anthropicのゲートウェイの文書は、開発者自身のサインインを転送するゲートウェイも説明しています。
- プロキシは、`User-Agent`も、Claude Codeがシステムプロンプトの先頭に付けるattributionのブロックも書き換えません。
- このプロキシは、運用者の組織の認められたメンバーのためのものです。組織の外の人に提供するには、Anthropicとの合意とOpenAIの承認が要ります。根拠は、[Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)の「Can customers offer Claude Code in their products?」、Anthropicの[Commercial Terms](https://www.anthropic.com/legal/commercial-terms)のD.4、OpenAIの[Usage Policies](https://openai.com/policies/usage-policies/)の「Providing access to our models」、OpenAIの[Services Agreement](https://openai.com/policies/services-agreement/)の3.1にあります。
- OpenAIは、APIキーの共有を規約に反するものとし、組織のメンバーそれぞれにprojectのキーを作るよう求めています。根拠は、OpenAIのヘルプの[Best practices for API key safety](https://help.openai.com/en/articles/5112595)です。`tables.rb`のキーには`credentials`を書けます。プロキシは、そのキーのリクエストを送るときに、プロバイダの認証情報の代わりにこの認証情報を使います。メンバーごとか用途ごとに、この方法でprojectのキーを分けて使ってください。
- Claude Codeのリクエストは、Claudeのモデルにだけ送ります。Anthropicの[Other LLM gateways](https://code.claude.com/docs/en/llm-gateway)は、ゲートウェイを通してClaude CodeをClaude以外のモデルへ送る使い方をサポートしないと書いています。フォールバック先は、同じAPIで同じモデルを受け付ける別のプロバイダです。プロキシは、過負荷を表す529のときだけフォールバック先を使います。別の組織のキーに切り替えてレート制限を避ける使い方はしないでください。
- Anthropicの[API credits for subscribers](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers)によると、Max、Ultra、Teamのプランに含まれるAPIクレジットは、Claude Codeの対話のセッションには使えません。プランのAPIクレジットがある組織のキーでClaude Codeのリクエストを送る前に、どの残高から料金が支払われるかを確かめてください。
- この例は、プロンプトも認証情報もログに書きません。プロンプトを記録するようにログを変えるときは、メンバーに知らせて同意を得てください。その場合も、認証情報はログから除きます。
- ngx_mrubyはAnthropicともOpenAIとも提携していません。どちらの会社も、このプロキシを推奨も保守もしていません。
- Legal and complianceによると、ゲートウェイを通したClaude Codeは、HIPAAに対応した構成の対象外です。Services Agreementの16.12によると、OpenAIのサービスは、OpenAIが対応している国と地域でだけ使えます。

<a id="claude-codeをつなぐ"></a>

## Messages APIの<wbr>クライアントを<wbr>つなぐ

Claude Codeは、`ANTHROPIC_BASE_URL`のURLへMessages APIのリクエストを送ります。`ANTHROPIC_AUTH_TOKEN`の値はbearerのトークンとして`Authorization`に入り、`ANTHROPIC_API_KEY`の値は`x-api-key`に入ります。リファレンス実装のプロキシは、どちらのヘッダも読みます。`CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`を設定すると、Claude Codeは起動時にプロキシへ`GET /v1/models?limit=1000`を送り、idに`claude`か`anthropic`を含むモデルを`/model`に加えます。このマシンで動かすリファレンス実装のプロキシにつなぐには、`settings.json`の`env`に環境変数を書き、`model`にモデルを書きます。

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://localhost:8080",
    "ANTHROPIC_AUTH_TOKEN": "local-key-team",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": "mock-claude-small",
    "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY": "1"
  },
  "model": "mock-claude-large"
}
```

`model`は、セッションを始めるときのモデルです。書かないと、Claude Codeは既定のClaudeのモデルで始まります。リファレンス実装のプロキシはどのキーにもそのモデルを許していないので、最初のプロンプトが403になります。プロキシのモデルは`/model`でも選べます。`ANTHROPIC_DEFAULT_HAIKU_MODEL`には、Claude Codeが小さいモデルに送るリクエストのために、キーで使えるモデルを書きます。Claude Codeの`/status`で、使っているベースURLを確かめられます。

2026年12月7日の試験では、Claude Code 2.1.221は`Accept-Encoding: gzip, deflate, br, zstd`を送りました。プロキシはこのヘッダを消します。Claude Codeはすべてのリクエストでプロンプトキャッシュを使い、入力のトークンのほとんどは、キャッシュへ書き込んだトークンか、キャッシュから読んだトークンでした。`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`を設定した`claude -p`は、`CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`を設定しても、`GET /v1/models`を送りませんでした。2026年12月6日に読んだClaude Codeの文書は、プロキシに次のことを求めています。このうち、プロキシがクエリに`?beta=true`の付いたリクエストを受け付けることと、`HEAD /api/hello`に404を返すことは、12月7日の試験でも確かめました。

- 推論のリクエストは`/v1/messages?beta=true`へ送られます。location `= /v1/messages`はこのパスに一致し、クエリは`proxy_pass`の`$is_args$args`で送ります。
- `anthropic-version`と`anthropic-beta`は、変えずにプロバイダへ届けます。プロキシが差し替えるのは、認証情報の2つのヘッダだけです。
- autoモードのClaude Codeは、ツールの呼び出しの確認をプロバイダに頼むことがあります。そのとき、`anthropic-beta`の値と一緒に、ボディの`safeguards`を送ります。確認の結果は、ストリームでは最後の`message_delta`の、ストリームでないレスポンスでは最上位の`safeguard_results`に入ります(2026年12月26日の公式ドキュメントより)。プロキシは、ヘッダ、ボディ、レスポンスを1バイトも変えずに通します。両方の形のレスポンスを、`agent_reference.rb`で確かめています。`change`を付けたイベントフィルタも、コードがそのイベントのデータを置き換えないかぎり、この欄を変えません。
- モデルの検出のリクエストは3秒で打ち切られ、リダイレクトは失敗として扱われます。そのため、`/v1/models`にはプロキシ自身が答えます。
- `retry-after`は秒数として読まれます。60を超えると、Claude Codeは再試行せずにすぐエラーを表示します。予算を使い切ったときの429には`retry-after: 3600`を付けるので、Claude Codeはそのリクエストを再試行しません。
- プロバイダのエラーは、変えずにClaude Codeへ届けます。リファレンス実装のプロキシで`proxy_intercept_errors`が受け取るのは529だけで、529はフォールバックのプロバイダへ送ります。529以外のエラーは、プロキシが変えずにそのままClaude Codeへ届けます。
- `/v1/messages/count_tokens`は任意です。無い場合、Claude Codeはコンテキストの使用量を文字数から見積もります。リファレンス実装のプロキシは、このパスに404を返します。
- Claude Codeは、接続を前もって確立するために`HEAD /api/hello`を送ります。プロキシは拒否してかまいません。リファレンス実装のプロキシは、このリクエストに404を返します。

出典：[Connect Claude Code to an LLM gateway](https://code.claude.com/docs/en/llm-gateway-connect)と[Claude Code gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol)。

<a id="codexをつなぐ"></a>

## Responses APIの<wbr>クライアントを<wbr>つなぐ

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

上の設定で、Codexはリクエストをこのプロキシへ送ります。環境変数`NGX_MRUBY_PROXY_KEY=local-key-team`を設定してCodexを起動すると、その値がbearerのトークンとしてプロキシへ送られます。`stream_idle_timeout_ms`は、Codexがストリームの次のイベントを待つ時間で、既定は300000です。プロキシの`proxy_read_timeout`は、これより長くしてあります。Codexは、モデルの一覧を`{base_url}/models`から独自の形式で読みます。リファレンス実装のプロキシがClaude Codeのために返すModels APIの形式とは違います。

2026年12月7日の試験では、Codex CLI 0.174.0は上のプロバイダの設定のままで動きました。Codexは`Accept-Encoding: zstd,gzip`を送り、プロキシはこのヘッダも消します。`GET /v1/models`は送りませんでした。gitのリポジトリの外のディレクトリで`codex exec`を動かすときは、`--skip-git-repo-check`が要ります。Codexは、失敗したリクエストを`request_max_retries`の回数まで送り直し、途中で切れたストリームを`stream_max_retries`の回数まで送り直します。既定の値は、それぞれ4と5です。送り直すたびにプロバイダへのリクエストが増えるので、値を小さくすると、1回の失敗で増えるリクエストの数を抑えられます。

出典は、2026-12-06に読んだCodexの[Advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced)と[Configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference)、およびコミット[`4a7cc49`](https://github.com/openai/codex/tree/4a7cc49a2350e06aed1fcda8125a043bc18ed36b)のソースコードです。ソースコードで読んだファイルは、項目ごとに次のとおりです。

- 既定のベースURLの`https://api.openai.com/v1`、`env_key`、`supports_websockets`：`codex-rs/model-provider-info/src/lib.rs`の`ModelProviderInfo`
- パスの`/responses`と`models`：`codex-rs/codex-api/src/endpoint/responses.rs`と`models.rs`
- `env_key`の環境変数の値を`Authorization: Bearer`で送る処理：`codex-rs/model-provider/src/auth.rs`と`bearer_auth_provider.rs`

## OpenTelemetryでリクエストを追跡する

nginxの[`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)は、リクエストごとにspanをOTLP/gRPCで送り、W3Cのトレースコンテキストをプロバイダへ渡します。このモジュールは、ngx_mrubyにも例のイメージにも入っていません。実体は[nginx-otel](https://github.com/nginx/nginx-otel)の動的モジュールです。読み込むnginxをビルドしたときと同じソースの`objs`ディレクトリを指定し、同じOSの上でCMakeを使ってビルドします。nginxは`--with-compat`を付けてビルドしておく必要があります。ビルドはgRPCに依存し、nginx-otelのREADMEは、CMakeのほかに`libc-ares-dev`と`libre2-dev`をインストールする手順を挙げています。nginx.orgは、自身のnginxのパッケージ向けに`nginx-module-otel`も配布していますが、そのnginxにngx_mrubyは入っていません。

モジュールをビルドしたら、次の設定でリファレンス実装のプロキシのリクエストを追跡できます。spanの属性は、`AgentProxy.admit`と`AgentProxy.route`がアクセスのフェーズで設定する変数と、`AgentProxy.charge`がリクエストの終わりに設定する変数を読みます。`gen_ai.*`の名前は、OpenTelemetryの生成AIのセマンティック規約のものです。その版は、[OpenTelemetryでリクエストを追跡するガイド](observability.md#サンプル)に書いてあります。

```nginx
load_module modules/ngx_otel_module.so;

http {
    otel_exporter {
        endpoint localhost:4317;
    }
    otel_service_name agent-proxy;

    map $uri $gen_ai_operation {
        /v1/messages  chat;
        /v1/responses chat;
        default       "-";
    }
    # The providers of tables.rb by the names of the semantic conventions.
    map $agent_provider $gen_ai_provider {
        a       anthropic;
        b       openai;
        c       anthropic;
        default "-";
    }

    server {
        otel_trace on;
        otel_trace_context propagate;
        otel_span_attr agent.client $agent_client;
        otel_span_attr agent.provider $agent_provider;
        otel_span_attr gen_ai.operation.name $gen_ai_operation;
        otel_span_attr gen_ai.provider.name $gen_ai_provider;
        otel_span_attr gen_ai.request.model $agent_model;
        otel_span_attr gen_ai.usage.input_tokens $agent_input_tokens;
        otel_span_attr gen_ai.usage.output_tokens $agent_output_tokens;
        # the rest of the server of examples/agent-proxy/nginx.conf
    }
}
```

`$otel_trace_id`を`log_format`に入れると、アクセスログの行からそのトレースをたどれます。トークン数を変数に設定するのは、logハンドラです。このモジュールのlogハンドラは、リクエストの終わりにspanの属性の値を読みます。mrubyのlogハンドラはそれより先に動くので、logハンドラが変数に代入したトークン数も、spanの属性に入ります。[OpenTelemetryでリクエストを追跡するガイド](observability.md)のテストは、このモジュールをテスト用のnginxに合わせてビルドし、イベントフィルタとlogハンドラを使って、トークン数がspanに入ることを確かめます。リファレンス実装のプロキシのこの設定は、そのテストでは動かしていません。モジュールのビルドの手順と制約も、そのガイドにあります。

<a id="v30のリクエスト"></a>

## v3系の<wbr>リクエスト

```diagram
agent-proxy-request
label: development
caption: モデルAPIの中継を通るリクエストのステップを、`next`で動く順に示します。レシピは`agent_proxy.rb`で、リファレンス実装のプロキシは`agent_reference.rb`で確かめています。
source: docs/proposals/v3-plan.md 414-454 565-583
source: test/conf/conf.d/60-agent-proxy.conf 14-111
source: examples/agent-proxy/nginx.conf 13-124
at: 48ec46aaa 2026-12-07
key: `Authorization`か<wbr>`x-api-key`の<wbr>クライアントの<wbr>キーを<wbr>確かめ、<wbr>登録されていない<wbr>キーには<wbr>JSONの<wbr>ボディで<wbr>401を<wbr>返す
limit: レシピの<wbr>`limit_conn`が、<wbr>キーごとに<wbr>2つ目の<wbr>同時の<wbr>ストリームへ<wbr>429を<wbr>返す
route: accessハンドラが<wbr>ボディの<wbr>`model`を<wbr>読み、<wbr>キーに<wbr>許可していない<wbr>モデルには<wbr>403を<wbr>返す
budget: リファレンス実装の<wbr>プロキシが<wbr>キーの<wbr>予算を<wbr>確かめ、<wbr>使い切っていれば<wbr>429を<wbr>返し、<wbr>残っていれば<wbr>プロバイダと<wbr>認証情報を<wbr>選ぶ
upstream: `proxy_pass`が<wbr>プロバイダの<wbr>認証情報、<wbr>Host、<wbr>TLSの<wbr>サーバー名を<wbr>付け、<wbr>`Accept-Encoding`を<wbr>外して<wbr>送る
fallback: プロバイダが<wbr>529を<wbr>返すと、<wbr>クライアントに<wbr>何も<wbr>届かない<wbr>うちに<wbr>`@fallback`へ<wbr>移り、<wbr>リクエストを<wbr>同じ<wbr>APIの<wbr>別の<wbr>プロバイダへ<wbr>送る
answer: プロバイダの<wbr>ほかの<wbr>レスポンスは、<wbr>ストリームも<wbr>エラーも、<wbr>そのまま<wbr>クライアントに<wbr>届く
```

<a id="v30のストリームのレスポンス"></a>

## v3系の<wbr>ストリームの<wbr>レスポンス

```diagram
agent-proxy-stream
label: development
caption: モデルAPIの中継が、ストリームのレスポンスを中継して使用量を計上するステップを、`next`で動く順に示します。
source: docs/proposals/v3-plan.md 414-454 565-583
source: test/conf/conf.d/60-agent-proxy.conf 44-55
source: examples/agent-proxy/nginx.conf 74-102
at: 48ec46aaa 2026-12-07
deadline: レスポンスヘッダを<wbr>送らない<wbr>プロバイダを、<wbr>最初の<wbr>バイトまでの<wbr>タイムアウトで<wbr>打ち切る<wbr>(`upstream_first_byte_timeout.rb`)
relay: nginxが<wbr>プロバイダの<wbr>イベントを、<wbr>届くたびに<wbr>変えずに<wbr>中継する<wbr>(`agent_proxy.rb`)
frame: イベントフィルタが<wbr>Cで<wbr>イベントを<wbr>区切り、<wbr>指定した<wbr>イベントごとに<wbr>Rubyを<wbr>1回<wbr>呼ぶ<wbr>(`event_filter.rb`)
usage: `AgentProxy.read_usage`が、<wbr>使用量を<wbr>含む<wbr>イベントから、<wbr>入力、<wbr>出力、<wbr>プロンプトキャッシュの<wbr>トークン数を<wbr>読む
charge: リクエストの<wbr>終わりに、<wbr>logハンドラの<wbr>`AgentProxy.charge`が<wbr>キーに<wbr>計上し、<wbr>トークン数と<wbr>金額を<wbr>変数に<wbr>入れる
cost: その後で<wbr>`access_log`が、<wbr>トークン数と<wbr>金額を<wbr>含む<wbr>行を<wbr>書く<wbr>(`log_before_access_log.rb`)
```

<a id="v30のエンドポイント"></a>

## v3系の<wbr>エンドポイント

```diagram
agent-proxy-endpoints
label: development
caption: モデルAPIの中継が自分で答えるもの、そのまま通すもの、拒否するものを、リクエストの種類ごとに示します。
source: docs/proposals/v3-plan.md 431-454
source: test/conf/conf.d/60-agent-proxy.conf 93-110
source: examples/agent-proxy/nginx.conf 104-133
at: 48ec46aaa 2026-12-07
own-errors: プロキシは<wbr>401と<wbr>429を<wbr>APIの<wbr>形式の<wbr>JSONで<wbr>自分で<wbr>返し、<wbr>リファレンス実装の<wbr>プロキシは<wbr>400と<wbr>403と<wbr>405も<wbr>同じ<wbr>形式で<wbr>返す
models: `GET /v1/models`には、<wbr>プロキシが<wbr>キーの<wbr>モデルの<wbr>一覧を<wbr>自分で<wbr>返す
pass: `POST /v1/messages`と<wbr>`POST /v1/responses`は、<wbr>ストリームも<wbr>含めて<wbr>そのまま<wbr>通る
upstream-errors: プロバイダの<wbr>エラーは<wbr>ボディとともに<wbr>届き、<wbr>タイムアウトの<wbr>時間内に<wbr>ヘッダが<wbr>届かなければ<wbr>プロキシが<wbr>504を<wbr>返す
upgrade: リファレンス実装の<wbr>プロキシは、<wbr>Responses APIの<wbr>WebSocketへの<wbr>`Upgrade`の<wbr>リクエストを<wbr>400で<wbr>拒否する
```

モデルAPIの中継の計画、プロトコルの範囲、ステップの順は、v3系の計画の[Agent proxy: the v3 use case](../../proposals/v3-plan.md#agent-proxy-the-v3-use-case)にあります。計画した機能のサンプルは、その機能とテストがマージされたときにこのページに載ります。

## リクエスト<wbr>あたりの<wbr>コスト

性能を比べるスクリプトの`test/perf/compare.sh`は、nginxがリクエストごとに実行する命令の数を、callgrindで数えます。下の表の2つのシナリオでは、`test/soak/handlers/`にある`agent_auth.rb`と`agent_route.rb`を動かします。この2つは、比較用の設定の中で、上のレシピと同じようにクライアントのキーを探し、ボディの`model`で振り分けます。測った日は2026年10月14日です。条件は、`PERF_N=20000`、nginx 1.31.6、aarch64のUbuntu 22.04のコンテナです。測ったのは、`next`のコミット`bc2488a`のツリーに、#561のmruby 4.0.0を入れたものです。結果を次に示します。

| 測った処理 | リクエストあたりの命令の数。括弧の中はGCを除いた数 |
|---|---|
| server rewriteハンドラでの認証の確認。Rubyなしで2 KBのPOSTをプロキシしたときと比べた増分 | 25,276 (23,305) |
| 2 KBのボディの`JSON.parse`と`model`での振り分け。Rubyを使わない同じプロキシと比べた増分 | 85,228 (82,097) |

各シナリオは、[性能の比較に入れたエージェントプロキシのシナリオ](../../test/README.md#agent-proxy-scenarios-in-the-comparison)にあります。
