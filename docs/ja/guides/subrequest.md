# サブリクエストの応答を使ってレスポンスを返す

3.0.0から使えます。在庫サービスへの問い合わせや権限の確認のように、ハンドラが自分のレスポンスを返す前に、別のlocationの応答を必要とすることがあります。2.xでは、`Nginx::Async::HTTP.sub_request`は`nil`を返し、応答は`Nginx::Async::HTTP.last_response`にしかありませんでした。contentハンドラでの使い方はドキュメントに無く、`Nginx::Async.sleep`の後に呼ぶと例外になりました。

3.0では、`sub_request`はワーカーをブロックせずにサブリクエストを待ち、ステータス、ヘッダ、ボディを持つ応答を返します。contentハンドラは、その応答から自分のレスポンスを作れます。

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

`internal`があるので、クライアントは`/internal/stock`に直接リクエストを送れません。サブリクエストは届きます。

## 気を<wbr>つけること

- `sub_request`は、post_read、server rewrite、rewrite、access、contentの各ハンドラで使えます。`mruby_set`のハンドラ、logハンドラ、出力のフィルタではnginxが待てないため、`RuntimeError`になります。
- locationの上流が応答しなかったときのように、サブリクエストがレスポンスのヘッダの前に終わると、`status`はnginxがサブリクエストを終えたときのステータスになり、ボディは空です。ボディを読む前に`status`を確かめてください。
- サブリクエストの応答のボディはメモリに置かれます。小さな答えに使い、大きなレスポンスの中継には使わないでください。
- ハンドラが待ってから再開する仕組みは、[ブロックせずに待つ](../concepts/async.md)にあります。
