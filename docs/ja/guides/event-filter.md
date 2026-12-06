# ストリームから使用量を読む

3.0.0で入る予定で、まだプレリリースにはありません。v3開発版の`next`ブランチで試せます。モデルAPIは、回答をSSE(server-sent events)のイベントとしてストリーミングで返し、出力トークン数のような回答の使用量は、そのうちの1つのイベントに入っています。ゲートウェイは、この使用量をアクセスログに書いたり、予算から差し引いたりします。2.xでレスポンスボディを読めるRubyのフィルタは`mruby_output_body_filter`だけです。このフィルタは、長さの分かるレスポンスを1つのバッファとして読み、ストリームは読まずに通します。そのため2.xでは、ストリーミングで返る回答の使用量をRubyで読めません。

[`mruby_output_event_filter`](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)は、メディアタイプが`text/event-stream`のレスポンスをイベントとして読み、`events=`に挙げた名前のイベントごとに、コードを1回動かします。コードは、[`Nginx::Filter::Event`](../../class_and_method/README.md#nginxfilterevent-class)でイベントを読みます。このフィルタは読むだけです。どのバイトも、nginxが受け取った時点で、そのままクライアントへ送られます。

## サンプル

locationは、Messages APIのストリームを中継します。フィルタが動くのは、入力トークン数がデータにある`message_start`と、メッセージ全体の出力トークン数がデータにある`message_delta`です。フィルタは2つの値を`mruby_variable`で宣言した変数に代入し、`access_log`は、フィルタが数えたイベントの数と一緒にそれらを書きます。テストでは、2つ目のserverがモデルAPIの代わりに4つのイベントを返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/85-guide-event-filter.conf
script: test/html/guide_event_filter.rb
compared: test/html/guide_event_filter.expected
```

テストケースはリクエストを1回送り、代わりのserverが返した4つのイベントが、そのままクライアントに届くことを確かめます。そして、nginxがアクセスログに書き足した行を、上に載せた行と比べます。

## 気を<wbr>つけること

- コードが動くのは、nginxの次のフィルタがそのイベントのバイトを受け取った後です。遅いクライアントや`limit_rate`のために、次のフィルタがまだバイトを持っていることがあり、コードはイベントを変えることも止めることもできません。キーごとに使用量で制限するときは、フィルタで使用量を共有辞書のカウンタに足し、そのキーの次のリクエストをaccessハンドラで拒否します。
- `max_size=`は、コードが受け取るイベントのデータの大きさの上限で、既定は1 MiBです。これより大きいイベントではコードは動かず、`$mruby_event_oversize`にその名前が入ります。OpenAI Responses APIの最後のイベントは回答全体を含むので、そのイベントを挙げるlocationでは、上限を大きくします。
- `Nginx::Var`の値を読むたび、代入するたびに、リクエストのメモリが使われ、nginxはリクエストの終わりにそれを解放します。1つのストリームに何度も来るイベントでは、途中の値を`Nginx::Request#store`に置き、最後のイベントで変数に1回だけ代入します。
- ファイルの形で書くときは、`cache`を付けるか、`mruby_cache on`にします。付けないと、nginxは挙げたイベントのたびにスクリプトを読んでコンパイルします。
- ストリームを区切る規則、フィルタが設定する変数、コードが呼べるメソッドは、[英語のディレクティブのリファレンス](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)にあります。
