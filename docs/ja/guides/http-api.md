# ハンドラからHTTPのAPIを呼ぶ

v3.0.0で入る機能です。v3.0.0-rc.5から試せます。ゲートウェイは、リクエストをupstreamへ送る前に、別のサービスに問い合わせることがよくあります。トークンが有効かを認可サーバーに、資格情報を鍵のサービスに、テナントの使用額を台帳に、プロンプトを通してよいかをガードレールに尋ねる場合です。こうしたAPIには、クライアントのリクエストではなく、ゲートウェイが組み立てたメソッド、ヘッダ、ボディを送ります。

v2系の`Nginx::Async::HTTP.sub_request`は、locationとクエリを受け取り、クライアントのリクエストのヘッダをそのlocationへ送ります。v3系では、`method:`、`body:`、`headers:`も受け取ります。どれかを指定した呼び出しは、指定した内容だけを送り、クライアントのヘッダもボディも送りません。ハンドラは、ワーカーをブロックせずにレスポンスを待ちます。

呼び出す先は同じnginxのlocationで、そのlocationの`proxy_pass`がサービスを指します。TLS、タイムアウト、負荷分散、接続の再利用は、これまでどおりnginxの設定で決めます。

## サンプル

`/documents/`のaccessハンドラは、リクエストごとに、Bearerトークンが有効かを認可サーバーのトークンイントロスペクションのエンドポイント([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662))に尋ねます。トークンを入れたフォームを、ゲートウェイの資格情報を`Authorization`に付けて`POST`で送ります。トークンが有効で、`aud`がこのAPIを指し、scopeの`documents`を持っていれば、トークンの`sub`を`X-Subject`に入れ、トークンは外して、リクエストをAPIへ送ります。

```sample
label: development
case: test/t/cases/sub_request_options.rb
conf: test/conf/conf.d/113-guide-http-api.conf
script: test/html/guide_http_api.rb
script: test/html/guide_http_api_introspect.rb
request: test/html/guide_http_api.request
response: test/html/guide_http_api.response
```

テストでは、認可サーバーとAPIの代わりに、18278番ポートのserverが応答します。本物の認可サーバーを使うテストはありません。テストケースは、トークンと資格情報を実行時に作り、`ACCESS_TOKEN`をトークンに置き換えてリクエストを送り、応答を上のレスポンスと比べます。同じ設定で、次のことも確かめます。

- Bearerトークンの無いリクエストには、401と`WWW-Authenticate: Bearer realm="documents"`を返します。有効でないトークンと、`aud`がこのAPIを指さないトークンには、これに`error="invalid_token"`を加えて返します。scopeの無いトークンには、403と`error="insufficient_scope"`を返します。
- `&`、`=`、`+`を含むトークンは、エスケープされ、フォームの1つの項目として認可サーバーに届きます。
- 認可サーバーがゲートウェイの資格情報を拒否したときや、JSONでない応答を返したときは、クライアントに503を返し、リクエストをAPIへ送りません。有効なトークンでも、`sub`が無いか空のとき、文字列でないとき、制御文字を含むときは、同じく503を返します。

## 気を<wbr>つけること

- ボディに入れる値はエスケープします。フォームには`Nginx::Utils.encode_parameters`、JSONには`JSON.generate`を使います。ヘッダの値にCRやLFなどの制御文字があると、何も送らないうちに`ArgumentError`になります。
- ボディを読む前に`status`を確かめます。サービスに接続できないときや、時間内に応答が無いときは、例外ではなく、502か504と空のボディになります。そのときクライアントに何を返すかを決めておきます。サンプルは、リクエストを通しません。
- トークンが有効かだけでなく、だれに向けたものかも確かめます。認可サーバーは多くのサービスのトークンを発行するので、`active`だけを見ると、ほかのサービスのトークンも通ります。`aud`の比較を省けるのは、認可サーバーが`aud`を返さず、自分のサービスに向けたものでないトークンに`"active": false`を返す設定のときだけです([RFC 7662の4節](https://www.rfc-editor.org/rfc/rfc7662#section-4))。
- 応答の値を次のリクエストのヘッダに入れるときは、先に値を確かめます。`proxy_set_header`は変数の値をそのまま書くため、`sub`に制御文字があると`X-Subject`の行が途中で終わることがあり、`sub`が空だと、だれのリクエストかがAPIに伝わりません。
- タイムアウトは、サービスのlocationに設定します。クライアントは、サービスの応答を待ち、その後でAPIの応答を待ちます。
- メモリの1ページより大きい応答を受け取るには、サンプルのように`subrequest_output_buffer_size`を大きくします。1MBより大きいボディを送るには、`client_max_body_size`を大きくします。どちらもサービスのlocationに書きます。
- サービスは`https://`で指定し、そのlocationに`proxy_ssl_server_name on`、`proxy_ssl_verify on`、`proxy_ssl_trusted_certificate`を設定します。資格情報を、そのサービスだけに送るためです。
- サービスのlocationの`proxy_ignore_headers X-Accel-Redirect;`は、残してください。nginxは、レスポンスのこのヘッダに従って、同じサーバーの別のlocationへ移ります。`internal`のlocationにも移り、サブリクエストでは、移った先の`allow`、`deny`、accessハンドラを動かしません。
- サービスのlocationでは、`$http_cookie`のようなヘッダの変数は、クライアントではなく、呼び出しのヘッダから決まります。`$host`も同じで、`headers:`の`Host`になります。`Host`を渡さなければ、`server_name`の最初の名前です。`set`、`map`、スクリプトが呼び出しの前に決めた値は、そのまま使えます。ただし、`server`のブロックに書いた`set`は、呼び出しでもう一度動き、値を決め直します。サービスのlocationの`proxy_set_header`が何を送るかを確かめてください。`server`や`http`のブロックから引き継ぐものも含みます。
- `$request_id`は、呼び出しでもクライアントのリクエストと同じ値です。`proxy_set_header X-Request-Id $request_id`で送れば、サービスのログとゲートウェイのログを突き合わせられます。詳しい説明と、使えるメソッド、エラーは、[リファレンス](../../class_and_method/README.md#the-options-of-sub_request)にあります。
- サンプルは、リクエストのたびに認可サーバーに尋ねます。回数を減らすには、応答を[shared dict](../../directives/README.md#mruby_shared_dict)に数秒だけ残します。キーにはトークンのダイジェストを使います。その場合、取り消されたトークンも、残した応答の期限が切れるまでは通ります。
- ゲートウェイの資格情報は秘密の値です。サンプルは、テストが値を入れたshared dictから読みます。実際の構成では、nginxだけが読めるファイルから、`mruby_init_worker`などでワーカーごとに1回読み込みます。

別のlocationの応答を使うだけの簡単な例は[サブリクエストを使う](subrequest.md)に、トークンのテナントとscopeで判断するゲートウェイの例は[MCPのツールをテナントごとに認可する](mcp-tool-authorization.md)にあります。
