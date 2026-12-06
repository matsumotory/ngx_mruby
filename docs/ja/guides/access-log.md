# Rubyの値をアクセスログに書く

3.0.0で入り、3.0.0-alpha.5で試せます。APIキーが属するテナント、そのプラン、リクエストを振り分けたモデルのように、ハンドラがリクエストについて決めたことを、アクセスログに残したい場面はよくあります。2.xでは、nginxは`access_log`が行を書いた後にmrubyのlogハンドラを動かしていたので、logハンドラが代入した変数はその行に出ませんでした。logハンドラより前に動くハンドラが決めた値は、文字列にしてから、`server`か`location`の`set`で宣言した変数に代入する必要がありました。

3.0では、次の3つを組み合わせます。

- [`Nginx::Request#store`](../../class_and_method/README.md#nginxrequeststore---hash)は、同じリクエストのすべてのハンドラとフィルタから読み書きできるHashです。accessハンドラは、Rubyの値のままlogハンドラに渡せます。
- logハンドラは`access_log`の前に動き、`access_log`はlogハンドラが代入した変数を書きます。この変更は、[3.0.0のリリースノート](../../releases/v3.0.0.ja.md#access_logがmrubyのlogハンドラが設定した変数と送ったステータスを書く770)にあります。
- [`mruby_variable`](../../directives/README.md#mruby_variable)は、ログの行に書く変数を、既定値つきで`http`ブロックに宣言します。`server`や`location`に`set`を書く必要はありません。

## サンプル

accessハンドラは、APIキーをアカウントの表で引きます。キーがあればアカウントのHashをstoreに置き、不明なキーには401を返します。logハンドラは、アカウントのテナントとプランを`log_format`の変数に代入します。拒否したリクエストでは、変数は既定値の`-`のままです。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/80-guide-access-log.conf
script: test/html/guide_access_log_auth.rb
script: test/html/guide_access_log.rb
compared: test/html/guide_access_log.expected
```

テストケースは、キーが`demo-key`のリクエストと、不明なキーのリクエストを1回ずつ送ります。そして、nginxがアクセスログに書き足した2行を、上に載せた2行と比べます。

## 気を<wbr>つけること

- storeはリクエストに属します。`error_page`や`try_files`、名前付きlocationへの内部リダイレクトの後も残り、サブリクエストは自分のstoreを持ちます。storeをグローバル変数に入れないでください。同じワーカーが次に処理するリクエストから見えてしまいます。
- logハンドラは、レスポンスを送った後に動きます。変数には代入できますが、リクエストやレスポンスを変えると`RuntimeError`になります。各メソッドを使えるハンドラは、[英語のリファレンスにある、メソッドを使えるハンドラの一覧](../../class_and_method/README.md#where-the-methods-work)にあります。
- `mruby_variable`には、`$uri`や`$http_`で始まる変数など、nginxやほかのモジュールが定義する名前を使えません。また、`http`ブロックにだけ書けます。既定値には変数を書けます。nginxは、リクエストの中でその変数が初めて読まれたときに値を計算します。
