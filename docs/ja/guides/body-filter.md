# ボディを書き換える

ボディフィルタは、nginxがレスポンスを送る間に動きます。レスポンスを作ったのがどのハンドラでも、upstreamでも同じです。[`mruby_output_body_filter`](../../directives/README.md#mruby_output_body_filter-mruby_output_body_filter_code-mruby_output_header_filter-and-mruby_output_header_filter_code)を使うと、Rubyのスクリプトは`Nginx::Filter#body`でボディを読み、`Nginx::Filter#body=`でボディを置き換えます。ヘッダフィルタの`mruby_output_header_filter`はその前に動き、レスポンスのヘッダを変えられます。

## サンプル

このlocationは、ディスクにあるテキストファイルを送ります。ヘッダフィルタは`Content-Type`を`text/html`にし、ボディフィルタは`&`、`<`、`>`をエスケープして、テキストをHTMLのページで包みます。

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/76-guide-body-filter.conf
script: test/html/guide_body_filter.rb
request: test/html/guide_body_filter.request
response: test/html/guide_body_filter.response
```

## フィルタが<wbr>例外を<wbr>出したとき

コードが、`rescue`しない例外で終わると、クライアントには500が届きます。フィルタが処理していたレスポンスは、ヘッダもボディも届きません。そのため、レスポンスから値を取り除くフィルタのコードが、ボディの別の部分のせいで失敗しても、その値がクライアントに届くことはありません。例外は`error.log`に出ます。500のページは、`error_page`で返せます。詳しくは[ディレクティブのリファレンス](../../directives/README.md#a-filter-that-raises)にあります。

レスポンスに何かを足すだけのフィルタは、`rescue`を書いて、元のレスポンスをそのまま送れます。次のフィルタは、JSONのオブジェクトにフィールドを1つ足します。下のリクエストで返るボディはJSONではないので、元のまま届きます。

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/141-guide-filter-rescue.conf
script: test/html/guide_filter_rescue.rb
request: test/html/guide_filter_rescue.request
response: test/html/guide_filter_rescue.response
```

例外の前にコードが変えたものは、変わったまま送られます。そのため、このコードは、ボディの設定を最後に行います。

## 気を<wbr>つけること

- ボディフィルタは、ディスクのファイルのような長さの分かるレスポンスを、1つのバッファとして読みます。`Content-Length`の無いレスポンスは、フィルタが読まないまま、nginxが先へ渡します。詳しくは[Nginx::Filter](../../class_and_method/README.md#nginxfilter-class)にあります。
- ngx_mrubyは、新しいボディの長さを`Content-Length`に入れて送ります。
- `Range`ヘッダの付いたリクエストには、ファイルでも、キャッシュされたレスポンスでも、upstreamのレスポンスでも、新しいボディの全体を200で返します。フィルタが作るボディからは、nginxが範囲を切り出せないためです。クライアントが大きいファイルの数バイトだけを求めたときも、nginxはupstreamにレスポンスの全体を求めます。ボディフィルタの無いlocationは、範囲で答えます。ボディの中の何かを隠すフィルタや確かめるフィルタのあるlocationでは、`proxy_set_header Range $http_range;`でヘッダをupstreamに送らないでください。フィルタに届くのが、クライアントの求めた部分だけになります。別の名前のヘッダやURIの引数で範囲を受け取るupstreamでも同じなので、そのlocationでは、そのヘッダや引数を渡さないでください。
- `slice`を使うと、フィルタは、すべての部分がそろってから、ボディ全体に対して1回動きます。最初の部分より後ろから始まる範囲には、416を返します。nginxは、その範囲から後ろの部分だけをupstreamに求めるためです。2つ目からの部分のどれかが届かないと、`error_page`のあるlocationでも、レスポンスを送らずに接続を閉じます。
- upstreamから来た、HEADへのレスポンス、204、304には、nginxにボディがありません。フィルタは動き、`Nginx::Filter#body`は空の文字列になります。
- フィルタがボディを設定すると、upstreamから来たHEADへのレスポンスには`Content-Length`が付きません。GETのときの新しいボディの長さが分からないためです。
- `Nginx::Filter#body`は、10485760バイト（10MB）以上のボディで`ArgumentError`を発生させます。この大きさは、`build_config.rb`の`MRB_STR_LENGTH_MAX`が決めます。このとき、クライアントには500が届きます。この大きさ以上のファイルは、ボディフィルタの無いlocationから送るか、上のように`rescue`して、元のまま送ってください。
- [ユースケース](../use_case/README.md)の[MarkdownをHTMLに変換する出力フィルタ](../use_case/README.md#markdownをhtmlに変換する出力フィルタ)は、同じ場所で、gemのmruby-discountを使ってMarkdownを変換します。このgemは今はビルドできません。
