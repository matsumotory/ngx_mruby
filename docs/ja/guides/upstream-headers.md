# 転送ヘッダを設定する

v3.0.0で変わり、v3.0.0-alpha.5で試せます。v3.0.0では、スクリプトが`Nginx::Headers_in#[]=`で設定したリクエストヘッダを、nginxのproxyモジュールは、クライアントが送ったヘッダと同じように扱います。v2系ではそう扱われず、次の2つが起きていました。

- locationが`proxy_set_header`でも設定するヘッダは、スクリプトの値と`proxy_set_header`の値の2行でupstreamに届きました。
- スクリプトが`Host`を設定すると、proxyモジュールの`Host`に加えて2つ目の`Host`の行が送られ、upstreamがnginxなら400を返しました。

v3系では、upstreamが受け取る各ヘッダは1行です。`proxy_set_header`で設定するヘッダと、`Host`や`Connection`のようにproxyモジュールが自分で設定するヘッダには、設定の値が使われます。スクリプトが設定したほかのヘッダは、その値のままupstreamに届きます。`proxy_set_header`で設定するヘッダの値をRubyで決めるときは、値を変数に代入し、その変数を`proxy_set_header`に書きます。

## サンプル

rewriteハンドラは、APIキーを表で引いてテナントを決めます。表に無いキーには401を返します。locationの`proxy_set_header`には無い`X-Tenant`を設定し、テナントのホスト名を、`proxy_set_header Host`に書いた`$backend_host`に代入します。v3系の変更を示すため、`proxy_set_header`でも設定する`X-Gateway`も設定します。upstreamは、受け取った3つのヘッダの値を返します。`$http_`の変数は、同じ名前の行が複数あると、値をカンマでつなぎます。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/82-guide-upstream-headers.conf
script: test/html/guide_upstream_headers.rb
request: test/html/guide_upstream_headers.request
response: test/html/guide_upstream_headers.response
```

クライアントは`X-Tenant: someone-else`を送りましたが、スクリプトが置き換えたので、upstreamはスクリプトの値だけを受け取りました。`X-Gateway`は、`proxy_set_header`の1行だけがupstreamに届きました。v2系では、スクリプトの行も届き、レスポンスには2つの値が並びます。テストケースは、表に無いキーも送り、401を期待します。

## 気を<wbr>つけること

- upstreamは`X-Tenant`を信頼します。その値は、サンプルのようにキーの表から取ってください。キーの先頭の文字のような形から決めると、どのクライアントでも好きなテナントを名乗れます。
- リクエストを変えるのは、post_read、server rewrite、rewrite、access、contentの各ハンドラと`mruby_set`にします。v3.0.0からは、変更が効かないlogハンドラや出力のフィルタでリクエストを変えると、メソッドとハンドラの名前を挙げた`RuntimeError`になります。v2系では無視されました。各メソッドを使えるハンドラは、[英語のリファレンスにある、メソッドを使えるハンドラの一覧](../../class_and_method/README.md#where-the-methods-work)にあります。
- `Host`のように、nginxが名前を知っていて自分で処理するリクエストヘッダがあります。nginxは、そうしたヘッダから`$host`を設定したり、サーバーを選んだりします。スクリプトが設定したヘッダには、この処理は動きません。
- スクリプトから見えるほかの変更は、[v2系からの移行](../migration/README.md#スクリプト)にあります。
