# JSONボディの値を1つ読む

3.0.0で入る予定で、まだプレリリースにはありません。v3開発版の`next`ブランチで試せます。モデルAPIの前に置くゲートウェイは、`model`のような、JSONのリクエストボディの値を1つだけ見て処理を決めることがよくあります。2.xのハンドラは、`Nginx::Request#get_body`でボディ全体を読み、`JSON.parse`で解析します。そのため、長い`messages`の配列も含めて、使わないキーまですべてRubyの値になります。また、RubyのStringの長さには上限があり、既定のビルドでは10 MiBです。これより大きいボディは、この方法では読めません。

[`Nginx::Request#body_json`](../../class_and_method/README.md#nginxrequestbody_jsonpath---object)は、解析したボディに`Hash#dig`を使ったときと同じように、パスの先の値を返します。このメソッドは、nginxが置いた場所にあるボディ全体をCのコードでパースし、返す値だけをRubyの値にします。メモリ上のボディも、nginxが大きなボディのために書く一時ファイルのボディも、`client_max_body_size`の大きさまで読めます。

## サンプル

`/v1/messages`のaccessハンドラは、`model`を読みます。許可するモデルのリストにあるモデルのリクエストは通し、後のcontentハンドラが読めるように、モデルをstoreに置きます。テストでは、このcontentハンドラがモデルAPIの代わりにレスポンスを返します。リストに無いモデルには403を、JSONではないボディには400を返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/84-guide-body-json.conf
script: test/html/guide_body_json.rb
request: test/html/guide_body_json.request
response: test/html/guide_body_json.response
```

テストケースは、ほかのモデルを指定したボディと、オブジェクトの途中で終わるボディも送り、403と400を受け取ります。

## 気を<wbr>つけること

- `get_body`と同じく、locationに`mruby_enable_read_request_body on`が要ります。nginxがボディを読み終える前に動くハンドラから呼ぶと、`RuntimeError`になります。
- ボディ全体が1つの正しいJSONになっていないときと、パスのキーが同じオブジェクトに2回以上あるときは、`Nginx::JSONError`になります。同じキーが繰り返されたときにどちらを使うかは、JSONパーサーによって違います。そのため、ハンドラが確かめたモデルと、上流が使うモデルが食い違うおそれがあります。
- リクエストの`Content-Type`は確かめません。どのメディアタイプを受け付けるかは、ハンドラで決めます。
- 返した値は、ほかのRubyの値と同じです。10 MiBより長いStringは`ArgumentError`になり、大きなArrayやHashはワーカーのメモリを使います。メッセージの配列全体ではなく、ハンドラが使う値だけを読んでください。
- パスの書き方、JSONの値ごとのRubyのクラス、1回目と2回目以降の呼び出しのコストは、[英語のメソッドのリファレンス](../../class_and_method/README.md#nginxrequestbody_jsonpath---object)にあります。
