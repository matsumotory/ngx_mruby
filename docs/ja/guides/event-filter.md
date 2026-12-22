# SSEから使用量を読む

v3.0.0で入る機能です。v3.0.0-beta.1から試せます。モデルAPIは、レスポンスをSSE(server-sent events)のイベントとしてストリーミングで返します。出力トークン数のようなレスポンスの使用量は、そのうちの1つのイベントに入っています。ゲートウェイは、この使用量をアクセスログに書いたり、予算から差し引いたりします。v2系でレスポンスボディを読めるRubyのフィルタは`mruby_output_body_filter`だけです。このフィルタは、長さの分かるレスポンスを1つのバッファとして読み、ストリームは読まずに通します。そのためv2系では、ストリーミングで返るレスポンスの使用量をRubyで読めません。

[`mruby_output_event_filter`](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)は、メディアタイプが`text/event-stream`のレスポンスをイベントとして読み、`events=`に指定した名前のイベントごとに、コードを1回動かします。コードは、[`Nginx::Filter::Event`](../../class_and_method/README.md#nginxfilterevent-class)でイベントを読みます。このガイドのフィルタは読むだけです。どのバイトも、nginxが受け取った時点で、そのままクライアントへ送られます。クライアントに届く内容を伏せたり、消したり、途中で止めたりするフィルタには、`change`を付けます([ストリーミングにガードレールを付ける](event-guardrail.md))。

## サンプル

locationは、Messages APIのストリームを中継します。フィルタが動くのは、データに入力トークン数が入っている`message_start`と、データにメッセージ全体の出力トークン数が入っている`message_delta`です。フィルタは2つの値を`mruby_variable`で宣言した変数に代入し、`access_log`は、フィルタが数えたイベントの数と一緒にそれらを書きます。テストでは、2つ目のserverがモデルAPIの代わりに4つのイベントを返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/85-guide-event-filter.conf
script: test/html/guide_event_filter.rb
compared: test/html/guide_event_filter.expected
```

テストケースはリクエストを1回送り、代わりのserverが返した4つのイベントが、そのままクライアントに届くことを確かめます。そして、nginxがアクセスログに書き足した行を、上に載せた行と比べます。

## 気を<wbr>つけること

- コードが動くのは、nginxの次のフィルタがそのイベントのバイトを受け取った後です。遅いクライアントや`limit_rate`のために、バイトが次のフィルタにバッファされたままのことがあります。そのため、コードはイベントを変えることも止めることもできません。変えたり止めたりするには、[`change`](event-guardrail.md)を付けます。キーごとに使用量を制限するときは、フィルタで使用量をshared dictのカウンタに足し、そのキーの次のリクエストをaccessハンドラで拒否します。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。
- `max_size=`は、コードが受け取るイベントデータのサイズの上限で、既定は1 MiBです。これより大きいイベントではコードは動かず、`$mruby_event_oversize`にそのイベントの名前が入ります。OpenAI Responses APIの最後のイベントはレスポンス全体を含むので、そのイベントを指定するlocationでは、上限を引き上げます。
- `Nginx::Var`の値は、読むたびと代入するたびにリクエストのメモリを使い、nginxはそのメモリをリクエストの終わりに解放します。1つのストリームに何度も来るイベントでは、途中の値を`Nginx::Request#store`に置き、最後のイベントで変数に1回だけ代入します。
- スクリプトをファイルで指定するときは、`cache`を付けるか、`mruby_cache on`にします。付けないと、nginxは指定したイベントのたびにスクリプトを読んでコンパイルします。
- フィルタは`Content-Encoding`をデコードしません。圧縮されたストリームではコードにイベントが渡らず、エラーログにも何も出ません。gzipを受け付けるクライアントにストリームを圧縮して返すプロバイダの前では、`proxy_set_header Accept-Encoding "";`でこのヘッダを消します。
- ストリームをイベントに区切る規則、フィルタが設定する変数、コードが呼べるメソッドは、[英語のディレクティブのリファレンス](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)にあります。
