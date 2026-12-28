# OpenTelemetryでリクエストを追跡する

v3.0.0で入る機能です。v3.0.0-beta.1から試せます。モデルAPIの前に置くAIゲートウェイは、リクエストごとのトレースをコレクターへ送ります。そのトレースに、応答したモデルと、リクエストが使った入力トークン数と出力トークン数が入っていると役に立ちます。nginxの[`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)は、リクエストごとにspanをOTLP/gRPCで送ります。`otel_span_attr`は、spanに属性を加えます。このモジュールは、その属性の値をリクエストの終わりに変数から読みます。

v2系では、ストリーミングで返るレスポンスの使用量を、Rubyで属性の変数に入れられません。v2系でレスポンスボディを読めるRubyのフィルタは`mruby_output_body_filter`だけで、このフィルタはストリームを読まずに通します。そのため、使用量が入ったイベントをRubyのコードが読めません。また、mrubyのlogハンドラは、nginxがngx_mrubyより先に初期化したモジュールのlogハンドラの後に動きました。logハンドラが代入した値をspanの属性が読めるかどうかは、モジュールを読み込む順序にも左右されました。

v3系では、次の3つを組み合わせます。

- [`mruby_output_event_filter`](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)は、`text/event-stream`のレスポンスのうち、指定した名前のイベントごとにRubyのコードを動かします。どのバイトも変えずにクライアントへ送ります。使い方は[SSEから使用量を読むガイド](event-filter.md)にあります。
- [`Nginx::Request#store`](../../class_and_method/README.md#nginxrequeststore---hash)は、フィルタが読んだ値をリクエストの終わりまで保持します。
- mrubyのlogハンドラは、logフェーズの最初に動きます。spanの属性を計算する`ngx_otel_module`のlogハンドラより先です。そのため、logハンドラがリクエストの終わりに属性の変数へ1回代入すれば、その値がspanに入ります。この変更は、[v3.0.0のリリースノート](../../releases/v3.0.0.ja.md#access_logがmrubyのlogハンドラが設定した変数と送ったステータスを書く770)にあります。

## サンプル

locationは、使用量を`message_start`と`message_delta`のイベントで返すモデルAPIのストリームを中継し、リクエストごとにトレースを送ります。リファレンス実装のプロキシが中継するAPIとその出典は、[モデルAPIの中継のガイド](agent-proxy.md)にあります。`gen_ai.*`の属性の名前と値は、OpenTelemetryの生成AIのセマンティック規約の[バージョン0.1.0](https://github.com/open-telemetry/semantic-conventions-genai/tree/v0.1.0/docs/gen-ai)に合わせています。この規約のステータスは「Development」です。規約と違う点は、[気をつけること](#気をつけること)にあります。

accessハンドラは、リクエストボディからモデルと`stream`を読みます。イベントフィルタは、`message_start`から応答したモデルと入力トークン数を、`message_delta`から出力トークン数を読んで、storeに置きます。logハンドラは、それらを、spanの属性が読む変数に代入します。どちらかのイベントが届く前にストリームが終わったときと、イベントにその値が無いときは、その値を入れる変数は、既定値の`-`のままです。locationは、トレースのIDの`$otel_trace_id`を、レスポンスヘッダ`X-Trace-Id`でクライアントに返します。テストでは、イベントフィルタのガイドにある、ポート18226のserverがモデルAPIの代わりに応答し、テストのOTLPレシーバーがコレクターの代わりにポート18229で待ち受けます。

```sample
label: development
case: test/t/cases/guide_observability.rb
conf: test/conf/conf.d/101-guide-observability.conf
script: test/html/guide_observability_request.rb
script: test/html/guide_observability_events.rb
script: test/html/guide_observability_log.rb
compared: test/html/guide_observability.expected
ci: full-matrix
```

| 属性 | 規約での扱い | このサンプルでの値 |
|---|---|---|
| `gen_ai.operation.name` | 必須 | `chat`。モデルに応答を求めるリクエストの値です |
| `gen_ai.provider.name` | 必須 | 規約が決めた、APIのプロバイダの名前 |
| `gen_ai.request.model` | 分かるときは必須 | リクエストボディの`model` |
| `gen_ai.request.stream` | ストリーミングのリクエストでは必須 | ボディに`"stream": true`があれば`true`、無ければ`false` |
| `gen_ai.response.model` | 推奨 | レスポンスに書かれたモデル |
| `gen_ai.usage.input_tokens` | 推奨 | キャッシュに書いたトークンとキャッシュから読んだトークンを含む、すべての入力トークン数 |
| `gen_ai.usage.output_tokens` | 推奨 | レスポンス全体の出力トークン数 |

上に載せた値を確かめるために、テストケースは、リクエストを1回送り、代わりのserverが返した4つのイベントを、クライアントがそのまま受け取ることを確かめます。次に、`X-Trace-Id`からトレースのIDを取り、そのトレースのspanがOTLPレシーバーに届くのを待ち、spanの値と比べます。代わりのserverは、`input_tokens`を25、それとは別に`cache_read_input_tokens`を100と返すので、属性の値は合計の125です。`service.name`は`otel_service_name`の値で、`http.status_code`は、このモジュールがすべてのspanに付ける属性の1つです。このテストには、ngx_mrubyに入っていないこのモジュールが必要です。そのためCIは、このテストをプルリクエストごとの実行では動かしません。動かすのは、マトリクスのすべてのセルをビルドする実行、つまり毎晩の実行とリリース前の確認だけです。詳しくは、[テストのドキュメントのOpenTelemetryの節](../../test/README.md#opentelemetry)にあります。

## 使うnginxに<wbr>合わせて<wbr>モジュールを<wbr>ビルドする

`ngx_otel_module`は、Apache License 2.0で公開されている[nginx-otel](https://github.com/nginx/nginx-otel)の動的モジュールです。nginxがこのモジュールを読み込めるのは、そのnginxをビルドしたソースの`objs`ディレクトリを指定して、同じOSの上でモジュールをビルドしたときだけです。そのため、このモジュールは、ngx_mrubyを入れたnginxと同じソースを使ってビルドします。次の手順は、nginx-otelのREADMEに沿って、Ubuntu 22.04の上でビルドします。nginxのソースは`/path/to/nginx-1.30.9`にあり、`build.sh`か自分の`./configure`で設定済みとします。

```sh
sudo apt-get install cmake build-essential pkg-config libc-ares-dev libre2-dev libssl-dev zlib1g-dev
git clone https://github.com/nginx/nginx-otel
cd nginx-otel && git checkout e3b6c98b1556e4c82cec39acc7be91a62449fa84
mkdir build && cd build
cmake -DNGX_OTEL_NGINX_BUILD_DIR=/path/to/nginx-1.30.9/objs ..
make -j4 ngx_otel_module
sudo cp ngx_otel_module.so /path/to/nginx/modules/
```

`git checkout`で指定したコミットは、このリポジトリのテストがビルドするコミットです。その`CMakeLists.txt`は、`cmake`の実行中にgRPC v1.49.4とopentelemetry-cpp v1.23.0をGitHubから取得します。取得する量は約630MBです。ビルドしたら、`nginx.conf`の先頭でモジュールを読み込みます。ngx_mrubyも動的モジュールにしている場合、2つの`load_module`の行の順序は結果に影響しません。ngx_mrubyは、nginxが設定を読むときに自分のlogハンドラをlogフェーズの先頭へ移すので、どちらの順序でも、`ngx_otel_module`のlogハンドラより先に動きます。

```nginx
load_module modules/ngx_otel_module.so;
```

`otel_exporter`には、OTLP/gRPCのコレクターのアドレスを書きます。OpenTelemetry Collectorなら、既定のポートは4317です。サンプルの設定は、テストを早く終えるために、spanを1秒ごとに送ります(`interval 1s`)。既定は5秒です。

## OpenTelemetry Collectorで<wbr>spanを<wbr>見る

次の[OpenTelemetry Collector](https://opentelemetry.io/docs/collector/)の設定は、spanをOTLP/gRPCで受け取って表示します。spanを保存するには、使っているトレースのバックエンドのエクスポーターを`debug`と並べて書きます。

```yaml title="collector.yaml"
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317

exporters:
  debug:
    verbosity: detailed

service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
```

nginxと同じホストで、この設定を試したイメージを使って起動します。

```sh
docker run -d --name otelcol -p 127.0.0.1:4317:4317 -v "$PWD/collector.yaml:/etc/otelcol/config.yaml:ro" otel/opentelemetry-collector:0.167.0@sha256:5aa3a4501ec3748a48ec7bc1558ce8803d8250f3f859cd8fbc789f3f771dac83
```

`otel_exporter`に`endpoint 127.0.0.1:4317;`と書き、locationにリクエストを送って、`docker logs otelcol`で出力を読みます。テストケースのリクエストでは、出力に次の行があります。

```text
    Name           : /v1/messages
    Kind           : Server
Attributes:
     -> http.status_code: Int(200)
     -> gen_ai.operation.name: Str(chat)
     -> gen_ai.provider.name: Str(anthropic)
     -> gen_ai.request.model: Str(mock-claude-large)
     -> gen_ai.request.stream: Str(true)
     -> gen_ai.response.model: Str(claude-opus-5-5)
     -> gen_ai.usage.input_tokens: Str(125)
     -> gen_ai.usage.output_tokens: Str(12)
```

CIはCollectorを起動しません。この確認の手順は、[テストのドキュメント](../../test/README.md#opentelemetry)にあります。

## 気を<wbr>つけること

- このモジュールが送れるのはOTLP/gRPCだけで、OTLP/HTTPでは送れません。ワーカーごとにスレッドを1つ起動し、そのスレッドがバッチをコレクターへ送ります。
- ワーカーのすべてのバッチが埋まっているか送信中のときは、このモジュールは次のリクエストのspanを捨てます。バッチは`batch_count`個あり、それぞれに`batch_size`個のspanが入ります。既定値は4と512です。捨てたときは、ワーカーの起動から捨てたspanの数を`OTel dropped records:`としてエラーログにレベル`notice`で書きます。書くのは1秒に1回までで、ほかに捨てたspanを数えるものはありません。コレクターが遅いか遠いサーバーでは、この2つの値を大きくします。`OTel dropped records:`の行が出るのは、`error_log`のレベルが`notice`、`info`、`debug`のどれかのときだけです。既定のレベルの`error`では出ません。
- `otel_span_attr`は、どの値も文字列として送ります。トークン数は、生成AIのセマンティック規約にある整数ではなく、`"125"`のような文字列としてコレクターに届きます。`gen_ai.request.stream`も、真偽値ではなく文字列の`"true"`です。`gen_ai.response.finish_reasons`のように値がリストの属性は送れません。
- このモジュールは、locationに書いた属性を、そのリクエストで値が無いものも含めてすべて送ります。モデルやトークン数が無いときは`-`が届きます。規約では、`gen_ai.request.stream`を付けるのはストリーミングのリクエストだけで、この属性が無ければ、ストリーミングではないリクエストという意味になります。このサンプルは、そのリクエストに`false`を送ります。規約は、`error.type`を失敗した操作だけに付けるよう求めているので、このサンプルには入れていません。ステータスは`http.status_code`にあります。
- 送るのは、nginxが処理したHTTPリクエストのspanです。種類はserverで、名前はlocationの名前です。規約が決めているのは、モデルを呼び出すクライアントのspanで、その種類はclientです。名前を変えるには、`otel_span_name`に値を書きます。
- 属性の変数を読むのは、リクエストの終わりの1回だけです。[モデルAPIの中継のガイド](agent-proxy.md#opentelemetryでリクエストを追跡する)にある、accessフェーズで設定する`$agent_model`のように、先に動くハンドラが代入した値もspanに入ります。
- このモジュールは、ngx_mrubyにも、v3.0.0のイメージにも入っていません。ngx_mrubyは、このモジュールを入れたイメージも公開しません。上の手順のように、読み込むnginxに合わせてビルドしてください。nginx.orgは、自身のnginxのパッケージ向けに`nginx-module-otel`を配布していますが、そのnginxにngx_mrubyは入っていません。
- 固定したコミットが使うgRPC v1.49.4は、OpenSSL 4.1.1ではビルドできません。nginxとこのモジュールは、OpenSSL 3.xでビルドしてください。
- このモジュールを読み込むnginxは、`--with-openssl-src`を付けてビルドしないでください。nginxは自分でビルドしたOpenSSLを、このモジュールはシステムのOpenSSLをリンクするので、1つのプロセスに2つのOpenSSLのライブラリが読み込まれます。
