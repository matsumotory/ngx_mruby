# MCPのツールをテナントごとに認可する

v3.0.0で入る機能です。MCPのための部品は、v3.0.0-rc.4から試せます。サンプルがゲートウェイで行うアクセストークンの検証は、いまは`next`ブランチにあり、まだプレリリースには入っていません。ほかの人が動かすMCPサーバーの前にnginxを置く運用者は、呼び出しがサーバーに届く前に、どのテナントがどのツールを呼べるかを決めたいはずです。引数で別のテナントを指定するエージェントを止めること、ツールを承認した後にサーバーが定義を変えたツールを止めること、クライアントのトークンをサーバーへ渡さないことも求められます。[nginxでMCPのサービスを守る](mcp-gateway.md)で紹介した、デフォルトのビルドに入るRubyのgemの`Nginx::MCP`は、これらの部品も提供します。対象は、MCPのリビジョン2026-07-28のStreamable HTTPのトランスポートです。

## v2系でできないこと

v2系のスクリプトは、JSON-RPCのボディを、ボディ全体のRubyのStringとしてしか読めず、`JSON.parse`で全体を解析します。そのため、ツールとテナントの引数を確かめるたびに、呼び出しのボディをコピーします。拒否のレスポンスは、nginxのHTMLのエラーページか、ステータスごとに`error_page`のlocationで返すJSONのボディで、401や403の`WWW-Authenticate`ヘッダは手で書きます。chunkedで届く`tools/list`のレスポンスは、ボディフィルタで読まれないまま通過するので、ツールの定義が変わっても気づけません。Rubyのグローバル変数に残す記録は、ワーカーごとに別々です。すべてのワーカーで記録を共有するには、v2系のデフォルトのビルドにあるmruby-localmemcacheを使います。これはメモリにマップしたファイルに置く独自のストアで、nginxの共有メモリや設定の外にあります。

## v3系でできること

accessハンドラがトークンを検証してから部品を呼び、locationの`mruby_output_body_reader`が`tools/list`のレスポンスを読みます。

- [`Nginx::Signature::JWT`](../../class_and_method/README.md#nginxsignaturejwt)は、JWTのアクセストークンをゲートウェイで検証します。認可サーバーが公開する公開鍵で署名を確かめ、このゲートウェイのために発行されたことと、期限が切れていないことも確かめます。鍵はlocationを通して取得し、[shared dict](../../directives/README.md#mruby_shared_dict)に置くので、ツールを呼び出すたびに認可サーバーへ問い合わせることはありません。
- `Nginx::MCP.unauthorized`は、401と`WWW-Authenticate: Bearer resource_metadata="..."`を返します。このヘッダは、protected resource metadataの場所をクライアントに伝えます。`Nginx::MCP.insufficient_scope`は、403と、`error="insufficient_scope"`、リクエストに要るscope、`resource_metadata`を返します。どちらも、MCPの認可の仕様が求める形です。`Nginx::MCP.method_not_found`は、エンドポイントが扱わないメソッドに、404とエラー-32601を返します。
- `Nginx::MCP::Policy`は、プリンシパル、テナント、プロファイルごとに呼べるツールを持ち、それ以外の`tools/call`を403とエラー-31006で拒否します。`Nginx::MCP::Request#check_tenant`は、トークンのテナントとは別のテナントを引数やヘッダで指定したリクエストを、403と-31006で拒否します。
- `Nginx::MCP::Pin`は、各ツールの定義をピン留めします。`mruby_output_body_reader`のコードとして指定する`Nginx::MCP.read_response`が、JSONやSSEのストリームで届くサーバーの`tools/list`のレスポンスを読み、各ツールの定義のSHA-256をshared dictに残します。後のレスポンスで定義が変わったツールは止め、その呼び出しには403とエラー-31007を返します。`tools/list`のレスポンスは、変えずにクライアントへ送ります。`Pin`は、呼び出しの`Mcp-Param-*`の各ヘッダも、ツールの定義にある`x-mcp-header`の指定と照合します。
- サーバーへ送るトークンは、ゲートウェイのトークンです。`proxy_set_header Authorization`で、Rubyのコードがテナントのサーバーのために選んだトークンを送るので、クライアントのトークンはゲートウェイから先へ出ません。MCPの認可の仕様は、サーバーが自分のために発行されたものではないトークンを転送することを禁じています。2つのlocationが、MCPのエンドポイントのパスとルートで、protected resource metadata(RFC 9728)を返します。

Rubyのリファレンスの[Nginx::MCP](../../class_and_method/README.md#nginxmcp-module)に、すべてのメソッド、引数、エラーのコードがあります。

## サンプル

ゲートウェイはポート18270で待ち受け、2つのテナント、`tenant-a`と`tenant-b`のMCPサーバーの前に立ちます。テストでは、ポート18272のモックが、それぞれのテナントのサーバーとして応答します。どちらのサーバーも、読むツールの`search_documents`と書くツールの`write_note`を持ち、引数の`tenant`を`Mcp-Param-Tenant`ヘッダに写すよう指定しています。モックのスクリプトは、テストのファイルの`mcp_tenant_backend.rb`です。`tenant-a`のモックは`tools/list`にJSONで2ページに分けて応答し、`tenant-b`のモックはSSEのストリームで応答します。readerは`search_documents`を、writerはそれに加えて`write_note`を呼べます。readerが`write_note`を呼ぶと、403と`insufficient_scope`、scopeの`mcp:read mcp:write`を返し、クライアントがそのscopeを求められるようにします。テナントとscopeは、JWTのアクセストークンの`tenant`と`scope`のクレームから読みます。`/_jwks`は、認可サーバーの公開鍵を取得します。テストでは、ポート18272のモックが、テストの鍵を公開します。実際の認可サーバーを使うテストはありません。

```sample
label: development
case: test/t/cases/mcp_tool_authorization.rb
conf: test/conf/conf.d/111-mcp-tool-authorization.conf
script: test/html/mcp_tool_authorization.rb
request: test/html/mcp_tool_authorization.request
response: test/html/mcp_tool_authorization.response
```

このリクエストは、`tenant-a`のreaderから送られ、引数の`tenant`と`Mcp-Param-Tenant`ヘッダで`tenant-b`を指定します。ゲートウェイは403とエラー-31006を返し、`tenant-b`のサーバーには何も届きません。テストケースは、`TENANT_A_READER_TOKEN`の部分を実行時に作ったトークンに置き換えてこのリクエストを送り、返ってきたレスポンスを上のレスポンスと比べます。同じ設定で、次のことも確かめます。

- トークンのないリクエストには、401と`WWW-Authenticate: Bearer resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp", scope="mcp:read"`、エラー-31004を返します。検証で拒否したトークンには、同じヘッダに`error="invalid_token"`を加えて返します。拒否するのは、audienceや発行元が違うトークン、期限の切れたトークン、`typ`が`at+jwt`ではなくアクセストークンではないトークン、署名が正しくないトークンです。scopeに`mcp:read`のないトークンには403と`error="insufficient_scope"`、-31005を、`tools/list`と`tools/call`以外のメソッドには404と-32601を返します。protected resource metadataは、2つのlocationのどちらでも返します。
- 認可サーバーから鍵を取得できていない間は、トークンを持つ呼び出しに、401ではなく503と`Retry-After`、エラー-31003を返します。401を返すと、クライアントは新しいトークンを求めますが、そのトークンも検証できないからです。
- readerが`write_note`を呼ぶと、403と`error="insufficient_scope"`、`scope="mcp:read mcp:write"`、-31005で拒否します。どのプロファイルも呼べないツールには403と-31006を返します。引数の`tenant`か`Mcp-Param-Tenant`ヘッダで別のテナントを指定したリクエストも、ヘッダがBase64の形でも、同じく403と-31006で拒否します。Bearer以外の方式の`Authorization`ヘッダには、トークンのないリクエストと同じ401を返します。
- 許可した呼び出しは、そのテナントのサーバーに1回だけ届き、サーバーはゲートウェイのトークンを受け取ります。クライアントのトークンは届きません。
- `tenant-a`のJSONと`tenant-b`のSSEのストリームのどちらでも、`tools/list`のレスポンスで`search_documents`の説明が変わると、その呼び出しには403と-31007を返します。`write_note`は引き続き通ります。`x-mcp-header`の指定がヘッダ名として正しくないツールにも、クライアントがそのツールを除外するのに合わせて、403と-31007を返します。
- あるクライアントの不正な`tools/list`や、サーバーが返したエラーのレスポンスは、別のクライアントの許可された呼び出しを止めません。`mruby_output_body_reader`の`max_size`を超えるレスポンスが届くと、そのサーバーを読めなかったものとして扱い、呼び出しに403と-31007を返します。次に読めるレスポンスが届けば、呼び出しはまた通ります。
- nginxを再起動したときのように記録を空にすると、`tools/list`を最初のページから最後のページまで読むまでは、最後のページだけを読んだ後も、呼び出しに400と-32020を返し、読んだ後は通します。その後は、サーバーの一覧にないツールに403と-31007を返します。`Mcp-Param-Tenant`がないか値が違えば、400と-32020を返します。
- [最初のガイド](mcp-gateway.md)の`tools/list`のキャッシュは、テナントごとに`namespace`を分けて使い、`Pin`がサーバーのレスポンスを読んでいる間だけキャッシュから応答します。

## 気を<wbr>つけること

- テナントとscopeはトークンから決めます。クライアントが付けるヘッダや引数からは決めません。トークンは、ポリシーと`Pin`の前に、accessハンドラで検証します。`auth_request`は、mrubyのaccessハンドラの後に動くからです。テナントがどのクレームに入るかは、認可サーバーによって違います。
- `audience:`には、protected resource metadataの`resource`と同じ文字列を書きます。クライアントは、`resource`を読み、その値を指定してトークンを求めます(RFC 8707)。認可サーバーは、その値をトークンの`aud`に書きます。MCPの認可の仕様は、`aud`を確かめることを求めています。ゲートウェイはサーバーへ自分のトークンを送るので、`aud`を確かめないと、利用者が別のサービスに渡したトークンでも、MCPサーバーを使えてしまいます。エンドポイントのURLを変えるときは、`audience:`と`resource`の両方を変えてください。
- 検証したトークンは、認可サーバーが失効させた後も、期限が切れるまで受け付けます。有効期間が数分のトークンを発行するように、認可サーバーを設定してください。失効したトークンをすぐに止める必要があるときや、トークンがJWTではないときは、トークンごとにイントロスペクションのエンドポイント(RFC 7662)へ問い合わせます。このエンドポイントは、トークンを、ゲートウェイの資格情報と一緒にPOSTで受け取り、`active`、scope、`aud`を返します。この場合も、ゲートウェイは`aud`を比べます。呼び出しのたびに認可サーバーへのリクエストが1つ増え、認可サーバーが止まっている間は、どの呼び出しも通せません。その書き方は、[ハンドラからHTTPのAPIを呼ぶ](http-api.md)にあります。
- 鍵は、10分たつか、手元にない鍵を示すトークンが来ると、取得し直します。鍵について気をつけることは[nginxでアクセストークンを検証する](verify-tokens.md)に、10秒のキャッシュを含む`/_jwks`の各ディレクティブの役割は[リファレンス](../../class_and_method/README.md#nginxsignatureremotekeys)にあります。
- ポリシーは、ゲートウェイでツール名から判断します。呼び出しがどのデータを読み書きできるかは、引き続きサーバーが判断します。ゲートウェイの拒否は、その判断の代わりになりません。
- `tools/list`のレスポンスは変えません。プロファイルが呼べないツールも一覧に残り、呼べば403を返します。プロファイルのツールだけを一覧に載せるゲートウェイは、[MCPのクライアントごとにツールを出し分ける](mcp-tool-profiles.md)にあります。
- `Pin`は、nginxの起動後に最初に読んだ各ツールの定義を残します。その時点ですでに悪意のあるサーバーは見つけられず、見つけられるのは定義の変更です。止めたツールは、記録を空にするまで止まったままです。記録を空にするのはnginxの再起動で、reloadでは同じ名前と大きさのゾーンが残ります。nginxが動いたまま新しい定義を受け入れるメソッドはありません。
- `Pin`のゾーンは、すべてのサーバーのすべてのツールが入る大きさにし、`evict`を付けずに宣言します。記録が消えないようにするためです。記録を書けないときは、そのサーバーを読めなかったものとして扱い、確かめないまま呼び出しを通さずに拒否します。理由はエラーログに書きます。
- `mruby_output_body_reader`は、各レスポンスを`max_size`まで保持します。`max_size`は最も大きい`tools/list`のレスポンスより大きくし、リーダーは圧縮されたレスポンスをデコードしないので、`proxy_set_header Accept-Encoding "";`を設定します。どちらかを誤ると、そのサーバーを読めなかったものとして扱います。
- `tools/list`もキャッシュするlocationでは、`Pin#check`の後に`Cache#serve`を呼び、テナントが同じエンドポイントを使うときは、テナントごとに`namespace`を分けます。定義の変更は、キャッシュしたレスポンスが期限切れになった時点、つまりサーバーが返した`ttlMs`のうちに見つかります。
- 各サーバーへのトークンは、ゲートウェイの秘密の値です。サンプルは、テストが値を入れたshared dictから読みます。実際の構成では、nginxだけが読めるファイルから、`mruby_init_worker`などでワーカーごとに1回読み込みます。
- -31004から-31007は、この部品のコードです。MCP 2026-07-28が、仕様で定義していないエラーコードに求めるとおり、JSON-RPC 2.0が予約する範囲の外にあります。

## この後に<wbr>来るもの

複数のMCPサーバーを1つのエンドポイントにまとめてツール名を付け替えることと、`tools/call`の結果を読むことは、これらの部品に含まれません。何を計画しているかは、[部品の設計](../../proposals/archive/mcp-gateway.md)と[用途の一覧](edge-control.md)にあります。
