# TCPの接続を許可する

streamモジュールは、TCPの接続をプロキシし、`listen ... udp`ではUDPのセッションもプロキシします。`stream`ブロックの`server`では、[`mruby_stream`](../../directives/README.md#stream-module-directives)で指定したRubyのスクリプトが、streamモジュールのaccessフェーズで動きます。スクリプトは、nginxがupstreamに接続する前に、セッションごとに1回動きます。スクリプトは`Nginx::Stream::Connection`でセッションのアドレスを読みます。スクリプトが`stream_status`を`Nginx::Stream::ABORT`にすると、セッションが閉じます。

## サンプル

スクリプトは、リストにあるアドレスからのセッションだけを通します。その後、nginxは接続をupstreamへプロキシします。ここでのupstreamは、テストの設定にあるポート18168のHTTPのサーバです。リクエストとレスポンスは、クライアントがTCPの接続で送るバイト列と受け取るバイト列です。

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/stream/42-guide-tcp.conf
script: test/html/guide_tcp.rb
request: test/html/guide_tcp.request
response: test/html/guide_tcp.response
```

## 気を<wbr>つけること

- streamモジュールは、UDPのセッションでもスクリプトを実行します。テストスイートが送るのはTCPだけです。
- スクリプトはnginxがクライアントのデータを読む前に動くので、判断に使えるのは、クライアントが送る内容ではなく、セッションのアドレスとポートです。
- 複数の`server`が同じ`listen`のアドレスを持ち、nginxが`server_name`で選ぶ設定では、どの名前の接続でも、そのアドレスのデフォルトサーバーのスクリプトが動きます。nginxが名前を読むのは、accessフェーズの後だからです。この理由で動かないスクリプトがほかのサーバーにあると、`nginx -t`が警告を出します。スクリプトはデフォルトサーバーに書くか、名前ごとに別の`listen`のアドレスを用意してください（例は[mruby_stream](../../directives/README.md#mruby_stream-and-mruby_stream_code)にあります）。
- `stream`ブロックは、`http`ブロックとは別に独自の`mrb_state`を持ちます。起動時に動くコードにも、`stream`ブロック専用のディレクティブの`mruby_stream_init`と`mruby_stream_init_worker`があります。
