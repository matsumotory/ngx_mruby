# 上流に送るリクエストヘッダを決める

3.0.0から、スクリプトが`Nginx::Headers_in#[]=`で設定したリクエストヘッダを、nginxのproxyモジュールは、クライアントが送ったヘッダと同じように扱います。2.xではそう扱われず、次の2つが起きていました。

- locationが`proxy_set_header`でも設定するヘッダは、スクリプトの値と`proxy_set_header`の値の2行で上流に届きました。
- スクリプトが`Host`を設定すると、proxyモジュールの`Host`の隣に2つ目の`Host`の行が送られ、上流がnginxなら400を返しました。

3.0では、上流が受け取る各ヘッダは1行です。`proxy_set_header`で設定するヘッダと、`Host`や`Connection`のようにproxyモジュールが自分で設定するヘッダには、設定の値が使われます。スクリプトが設定したほかのヘッダは、その値のまま上流に届きます。nginxの設定ファイルの値が使われるヘッダの値をRubyで選ぶときは、変数に代入し、その変数を`proxy_set_header`に書きます。

## サンプル

rewriteハンドラは、APIキーからテナントを決めます。locationの`proxy_set_header`には無い`X-Tenant`を設定し、テナントのホスト名を、`proxy_set_header Host`に書いた`$backend_host`に代入します。上流は、受け取った2つのヘッダを返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/82-guide-upstream-headers.conf
script: test/html/guide_upstream_headers.rb
request: test/html/guide_upstream_headers.request
response: test/html/guide_upstream_headers.response
```

クライアントは`X-Tenant: someone-else`を送りましたが、スクリプトが置き換えたので、上流はスクリプトの値だけを受け取りました。

## 気を<wbr>つけること

- リクエストを変えるのは、post_read、server rewrite、rewrite、access、contentの各ハンドラと`mruby_set`にします。3.0.0からは、変更が効かないlogハンドラや出力のフィルタでリクエストを変えると、メソッドとハンドラの名前を挙げた`RuntimeError`になります。2.xでは何も起きずに無視されました。各メソッドを使えるハンドラは、[Where the methods work](../../class_and_method/README.md#where-the-methods-work)にあります。
- nginxは、`Host`などのよく使われるリクエストヘッダから`$host`を設定したりサーバーを選んだりします。スクリプトが設定したヘッダには、この処理は動きません。
- スクリプトから見えるほかの変更は、[2.xからの移行](../migration/README.md#スクリプト)にあります。
