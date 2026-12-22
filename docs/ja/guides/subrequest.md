# サブリクエストを使う

v3.0.0で入り、v3.0.0-alpha.5で試せます。在庫サービスへの問い合わせや権限の確認のように、ハンドラが自分のレスポンスを返す前に、別のlocationのレスポンスを必要とすることがあります。v2系では、`Nginx::Async::HTTP.sub_request`は`nil`を返し、レスポンスは`Nginx::Async::HTTP.last_response`にしかありませんでした。contentハンドラでの使い方はドキュメントに無く、`Nginx::Async.sleep`の後に呼ぶと例外になりました。

v3系では、`sub_request`はワーカーをブロックせずにサブリクエストを待ち、ステータス、ヘッダ、ボディを持つレスポンスを返します。contentハンドラは、そのレスポンスから自分のレスポンスを作れます。

## サンプル

`/orders/42`のcontentハンドラは、内部のlocationの`/internal/stock`に商品の在庫を尋ね、注文できるかどうかをJSONのボディで返します。サブリクエストのステータスが200でなかったときは、503を返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/81-guide-subrequest.conf
script: test/html/guide_subrequest.rb
request: test/html/guide_subrequest.request
response: test/html/guide_subrequest.response
```

`/internal/stock`のlocationには`internal`があるので、クライアントはこのlocationにリクエストを直接送れませんが、サブリクエストは届きます。

## 気を<wbr>つけること

- `sub_request`は、post_read、server rewrite、rewrite、access、contentの各ハンドラで使えます。`mruby_set`のハンドラ、logハンドラ、出力のフィルタではnginxが待てないため、`RuntimeError`になります。
- locationのupstreamが応答しなかったときのように、サブリクエストがレスポンスのヘッダの前に終わると、`status`はnginxがサブリクエストを終えたときのステータスになり、ボディは空です。ボディを読む前に`status`を確かめてください。
- サブリクエストのレスポンスのボディはメモリに置かれます。小さなレスポンスに使い、大きなレスポンスの中継には使わないでください。
- この呼び出しは、クライアントのリクエストのヘッダを付けたGETです。メソッド、ボディ、ヘッダを自分で決めて送る方法は、[ハンドラからHTTPのAPIを呼ぶ](http-api.md)にあります。
- ハンドラが待ってから再開する仕組みは、[ブロックせずに待つ](../concepts/async.md)にあります。
