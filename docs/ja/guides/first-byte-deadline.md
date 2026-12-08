# 応答しない転送先を打ち切る

v3.0.0で入る機能です。v3.0.0-alpha.5から試せます。何も送らないupstreamに対するnginxのタイムアウトは`proxy_read_timeout`の1つだけです。このタイムアウトは連続する2回の読み込みの間隔に効き、レスポンスのヘッダを待つ時間にも、ボディのデータが途切れる間にも同じように効きます。モデルAPIのストリーミングのレスポンスを中継するlocationでは、この値を、ストリームのデータが途切れる最も長い間より長くする必要があり、数分にすることもよくあります。v2系では、リクエストを受け付けたまま応答しないサーバーがあると、クライアントもその時間だけ待たされます。

[`mruby_upstream_first_byte_timeout`](../../directives/README.md#mruby_upstream_first_byte_timeout)は、最初のバイトまでのタイムアウトを決めます。このタイムアウトは、レスポンスのヘッダを待つ時間だけにかかります。タイムアウトすると、nginxは`proxy_read_timeout`が切れたときと同じようにそのサーバーを諦め、`proxy_next_upstream`に従って次のサーバーへリクエストを送るか、504を返します。レスポンスが始まった後にデータが途切れる間には、`proxy_read_timeout`がそのまま効きます。このディレクティブを使っても、Rubyのコードは実行されません。

## サンプル

`upstream`ブロックには2つのサーバーがあります。1つ目は、レスポンスを始めないモデルAPIのように、リクエストを受け付けてから5秒間何も送りません。そのハンドラが下のスクリプトです。2つ目はすぐに応答するbackupです。タイムアウトは1秒で、`proxy_next_upstream error timeout`があるので、タイムアウトするとnginxはリクエストをbackupに送ります。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/79-guide-first-byte.conf
script: test/html/guide_first_byte_slow.rb
request: test/html/guide_first_byte.request
response: test/html/guide_first_byte.response
```

テストケースはリクエストを送り、約1秒後にbackupのレスポンスを受け取ります。このディレクティブが無いと、nginxは1つ目のサーバーを待ち、クライアントは5秒後にそのレスポンスを受け取ります。

## 気を<wbr>つけること

- nginxは、サーバーを選んだときに時間を計り始め、レスポンスのヘッダをすべて読んだときに計り終えます。接続、TLSのハンドシェイク、リクエストの送信も、この時間に含まれます。試行ごとに同じ長さのタイムアウトがかかるので、応答しないサーバーが2つあると、クライアントは2倍の時間を待ちます。
- nginxがPOSTを次のサーバーへ送るのは、`proxy_next_upstream ... non_idempotent`を書いたときだけです。1つ目のサーバーがすでに処理を始めていると、リクエストは2回処理されます。
- このディレクティブは、nginxが変数から取るアドレス(`proxy_pass http://$address;`)には効きません。変数の値が`upstream {}`ブロックの名前のときは効きます。効かないリクエストについては、nginxが`warn`のレベルのログを1行書きます。
- `proxy_request_buffering off`のときと`grpc_pass`のときは、計測中もクライアントがボディを送り続けるため、nginxは、ボディをupstreamへ送り終えるまで計測をやり直します。
- このディレクティブが効くモジュールと、リクエストあたりのコストは、[ディレクティブのリファレンス](../../directives/README.md#mruby_upstream_first_byte_timeout)にあります。
