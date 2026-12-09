# レスポンスボディを読む

v3.0.0で入る機能で、`next`ブランチで開発中です。まだどのプレリリースにも入っていません。ゲートウェイは、レスポンスが通ったことだけでなく、その中身を知りたいことがあります。たとえば、MCPサーバーが`tools/list`への応答で返すツールの名前や、ストリーミングでないJSONのAPIがレスポンスの最後に返す使用量です。こうしたレスポンスは、サーバーが送り始める時点で長さが分からないため、`Content-Length`を付けずにchunkedで送られることがよくあります。v2系でレスポンスボディを読めるRubyのフィルタは`mruby_output_body_filter`だけです。このフィルタは、長さの分かるレスポンスを1つのバッファとして読み、chunkedのレスポンスは読まずに通し、nginxは`body filter don't support chunked response`とログに書きます。そのためv2系では、こうしたレスポンスの中身をRubyで読めません。

[`mruby_output_body_reader`](../../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code)は、chunkedでも`Content-Length`付きでも、各レスポンスのボディを`max_size`まで保持し、レスポンスの終わりでコードを1回動かします。コードは、[`Nginx::Filter::Body`](../../class_and_method/README.md#nginxfilterbody-class)でボディを読みます。`#data`はバイト列を返し、`#json(*path)`は、`Nginx::Filter::Event#json`がイベントについて返すのと同じように、ボディをJSONとして読んだ値を1つ返します。このリーダーは読むだけです。どのバイトも変わらずにクライアントへ送られ、コードを待つのはレスポンスの最後のバイトだけです。

## サンプル

locationは、MCPサーバーの応答を中継します。リーダーは、JSON-RPCの応答の配列`result.tools`を読み、ツールの名前を`mruby_variable`で宣言した変数に代入し、`access_log`がそれを書きます。`max_size`より大きいボディとJSONでないボディでは、名前の代わりにそれぞれを示す語を書きます。テストでは、2つ目のserverがMCPサーバーの代わりに、2つのツールを返す`tools/list`の応答をchunkedで返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/103-guide-body-reader.conf
script: test/html/guide_body_reader.rb
compared: test/html/guide_body_reader.expected
```

テストケースはリクエストを1回送り、代わりのserverの応答が、chunkedのまま変わらずにクライアントに届くことを確かめます。そして、nginxがアクセスログに書き足した行を、上に載せた行と比べます。

## 気を<wbr>つけること

- コードは、nginxが最後のバイトを送る前に、レスポンスの終わりで動きます。そのため、レスポンスの終わりはコードが終わるまで待ちます。コードは、必要な値を読んで記録するだけの短いものにします。変数やshared dictのカウンタなど、コードが記録したものは、クライアントがレスポンスの終わりを受け取る前にそろっています。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。
- コードはレスポンスを変えることも止めることもできません。終わりの時点で、nginxはヘッダと最後より前のバイトを送り終えています。レスポンスの中身に応じて動作を変えるときは、中身をshared dictに記録し、次のリクエストでaccessハンドラが判断します。
- `max_size=`は、コードが受け取るボディの上限で、既定は1 MiBです。リーダーは、レスポンスごとに、最初のバイトから終わりまで、コードが受け取る部分をメモリに保持します。確保する大きさは、ボディの長さで、`max_size`までです。これより大きいボディは上限まで保持し、`Nginx::Filter::Body#truncated?`が`true`になり、`#json`は例外を投げます。クライアントには、それでもすべてのバイトが届きます。
- upstreamが途中で接続を閉じたときや、クライアントが切断したときのように、終わらなかったレスポンスでは、コードは動きません。HEADリクエストへの応答や204、304のように、ボディのないレスポンスでも動きません。それ以外のレスポンスでは、ステータスにかかわらず、空のボディでも動きます。静的ファイルへの`Range`ヘッダ付きのリクエストなどに返す206では、リーダーが保持するのは、リソース全体ではなく、nginxが送る範囲のバイト列です。
- リーダーが保持するレスポンスでは、nginxは`sendfile`を使いません。静的ファイルや、一時ファイルにバッファしたupstreamのレスポンスをメモリに読み込んでから送ります。`max_size`より後ろのバイトも同じです。リーダーは、コードが中身を読むレスポンスのlocationに置き、大きなファイルも返す`server`ブロックには置きません。
- リーダーは`Content-Encoding`をデコードしません。圧縮されたレスポンスでは、`#data`は`nil`になり、`#content_encoding`がその圧縮の形式を返します。gzipを受け付けるクライアントに圧縮して返すサーバーの前では、`proxy_set_header Accept-Encoding "";`でこのヘッダを消します。
- スクリプトをファイルで指定するときは、`cache`を付けるか、`mruby_cache on`にします。付けないと、nginxはレスポンスのたびにスクリプトを読んでコンパイルします。
- SSEのストリームには、ストリーム全体を保持せずにイベントが届くたびに動く[イベントフィルタ](event-filter.md)を使います。
- コードが呼べるメソッドと、サブリクエストやほかの出力フィルタと組み合わせたときの動作は、[英語のディレクティブのリファレンス](../../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code)にあります。
