# サーバー名で証明書を選ぶ

複数のサーバー名を受け持つHTTPSのサーバーは、クライアントがTLSのハンドシェイクのSNI(Server Name Indication)で送った名前に合う証明書を、そのクライアントに送る必要があります。ngx_mrubyは、接続に使う証明書をOpenSSLが選ぶときに、Rubyで書いたハンドシェイクのハンドラ([`mruby_ssl_handshake_handler`](../../directives/README.md#mruby_ssl_handshake_handler-and-mruby_ssl_handshake_handler_code))を動かします。ハンドラでは、[`Nginx::SSL`](../../class_and_method/README.md#nginxssl-class)でサーバー名を読み、証明書を設定します。v2系にも同じハンドラと同じメソッドがあります。このガイドでは、ハンドシェイクの間にファイルを読まない書き方を示します。

## nginxだけで足りる場合

nginxは、ngx_mrubyを使わずに、次の2つの方法でSNIから証明書を選べます。

- 名前ごとに`server`ブロックを書き、それぞれに`server_name`、`ssl_certificate`、`ssl_certificate_key`を書く方法です。nginxは、設定を読むときに、これらのファイルを1回だけ読み込みます。
- nginx 1.15.9からは、`ssl_certificate`と`ssl_certificate_key`に変数を書けます。たとえば、`map`で`$ssl_server_name`からファイルを選べます。1.15.10からは、`data:$variable`の形で、変数からPEMを渡せます。詳しくは、nginxの[`ssl_certificate`のリファレンス](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate)にあります。変数を使うと、nginxはハンドシェイクのたびに証明書を読み込みます。1.27.4からは、`ssl_certificate_cache`で、読み込んだ証明書をキャッシュできます。

設定に書いた名前の一覧で足りるなら、コードの要らないこれらの方法を使ってください。ハンドシェイクのハンドラが向いているのは、証明書の選び方をコードで書く場合です。たとえば、名前の一覧ではなく名前に当てはめる規則で選ぶ場合、`server`ブロックのRubyのコードが作り、その`server`ブロックのほかのハンドラと共有するテーブルで選ぶ場合、選んだ結果を`Nginx::SSL.log`でログに書く場合です。

## 書き方

名前ごとの証明書と鍵は、nginxが設定を読む間に1回だけ読み、テーブルに入れます。読む場所は、`http`ブロックの[`mruby_init_code`](../../directives/README.md#mruby_init-and-mruby_init_code)か、`server`ブロックの[`mruby_server_context_handler_code`](../../directives/README.md#mruby_server_context_handler_code)です。サンプルは後者を使います。どちらのコードも、masterプロセスの中で、nginxを起動したユーザーの権限で動きます。そのため、nginxが`ssl_certificate_key`のファイルを読むのと同じように、rootだけが読める鍵のファイルも読めます。詳しくは[信頼境界](../security/trust-boundary.md#信頼する設定とコード)にあります。各ワーカーは、起動するときにこのテーブルのコピーを持ちます。ファイルが無いなどの理由でコードが例外を投げると、nginxはその設定を受け付けません。起動のときはnginxが起動せず、リロードのときは前の設定のまま動き続けます。ディスクの証明書を置き換えた後は、`nginx -s reload`で設定を読み直すと、新しい証明書がハンドシェイクで使われます。

ハンドシェイクのハンドラは、サーバー名でテーブルを引き、[`certificate_data=`](../../class_and_method/README.md#nginxsslcertificate_datastring)と[`certificate_key_data=`](../../class_and_method/README.md#nginxsslcertificate_key_datastring)で証明書と鍵を設定します。サーバー名はクライアントが決めます。テーブルを引くだけにして、名前からファイルのパスを作らないでください。詳しくは[信頼境界](../security/trust-boundary.md#運用者のコードの責任)にあります。ハンドラが証明書を設定しなかったハンドシェイクでは、nginxは`ssl_certificate`の証明書を送ります。ただし、これは`ssl_certificate`に変数ではなくファイルを書いた場合です。詳しくは「気をつけること」の終わりから2つ目の項目にあります。ワーカーがハンドシェイクのたびにスクリプトをディスクから読まないように、`mruby_ssl_handshake_handler`に引数`cache`を付けるか、コードを`mruby_ssl_handshake_handler_code`に書いてください。

## サンプル

`server`ブロックは、nginxが設定を読む間に、`a.example.test`と`b.example.test`の証明書をテーブル`GUIDE_CERTIFICATES`に読み込みます。`ssl_certificate`で指定した既定の証明書に書かれた名前は、`default.example.test`です。`__NGXDOCROOT__`は、`test.sh`が3つの証明書を書くディレクトリです。実際の設定では、証明書を置いたディレクトリを書いてください。

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/86-guide-certificate.conf
script: test/html/guide_certificate.rb
compared: test/html/guide_certificate.expected
```

テストケースは、`openssl s_client`で4回接続します。テーブルにある2つの名前で1回ずつ、テーブルに無い`c.example.test`で1回、サーバー名を送らずに1回です。上の各行は、クライアントが送った名前と、nginxが返した証明書に書かれた名前です。

## 気を<wbr>つけること

- ハンドラは、OpenSSLの証明書のコールバックの中で動き、ワーカーはハンドラが終わるのを待ちます。ハンドラの中ではまだリクエストが無いので、`Nginx::Async`は`RuntimeError`を投げます。ハンドラの中で、ネットワークのサービスに問い合わせたり、ファイルを読んだりしないでください。パスを受け取る[`certificate=`](../../class_and_method/README.md#nginxsslcertificatestring)と`certificate_key=`を使うと、ワーカーはハンドシェイクの間にそのファイルを読みます。
- `certificate_data=`と`certificate_key_data=`は、PEMのテキストをOpenSSLに渡します。OpenSSLは、ハンドラがPEMを設定したハンドシェイクのたびに、PEMを解析します。このPEMの解析には、`ssl_certificate_cache`は効きません。解析にかかるハンドシェイクごとのコストは測っていません。
- サンプルのハンドラは、クライアントが送った名前をそのままテーブルで引くので、大文字と小文字を区別します。サーバー名を送らないクライアントでは、`servername`が空の文字列を返し、クライアントは既定の証明書を受け取ります。
- ハンドラが例外を投げると、ハンドシェイクは失敗し、クライアントは証明書を受け取れません。
- どの`server`ブロックのコードで定義した定数も、`http`ブロックに1つだけある`mrb_state`に入り、すべての`server`ブロックがこの`mrb_state`を共有します。そのため、テーブルの定数には、ほかのスクリプトが使わない名前を付けてください。
- 同じ`server`ブロックで、ハンドラと、変数を書いた`ssl_certificate`や`ssl_certificate_key`を組み合わせないでください。理由はソースから分かります。ハンドシェイクのハンドラがある`server`ブロックでは、ngx_mrubyが設定をmergeする間に、その`server`ブロックのSSLのコンテキストに`SSL_CTX_set_cert_cb`を呼びます。1つのコンテキストに置ける証明書のコールバックは1つなので、nginxが変数の証明書を読み込むために登録したコールバックが置き換わります。そのため、nginxは変数の証明書を読み込まず、ハンドラが何も設定しなかったハンドシェイクでも、その証明書は使われません。この組み合わせはテストしていません。
- TLS 1.3のセッション再開はテストしていません。
