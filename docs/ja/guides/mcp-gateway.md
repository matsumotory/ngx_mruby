# nginxでMCPのサービスを守る

v3.0.0で入る機能で、いまは`next`にあります。まだプレリリースには入っていません。MCPのサービスをnginxの後ろで動かす運用者は、どのツールの前にも同じ確認を置きたいはずです。リクエストがヘッダの言うとおりの内容か、呼ぶ側ごとの上限、同じ呼び出しをループで繰り返すエージェントの停止、ツールの一覧のキャッシュ、ユーザーの入力を残さない呼び出しごとのログ、そしてサービスが遅いときや止まっているときにMCPのクライアントが理解できる答えです。デフォルトのビルドに入っているRubyのgemの`Nginx::MCP`が、これらの部品を運用者のハンドラに渡します。対象は、MCPのリビジョン2026-07-28のStreamable HTTPのトランスポートです。

## v2系でできないこと

v2系のスクリプトは、JSON-RPCのボディを、ボディ全体のRubyのString(`Nginx::Request#body`)としてしか読めません。上限は10 MiBで、nginxがボディを一時ファイルに書いた後は`nil`になります。読んだボディは`JSON.parse`で全体を解析します。Rubyのグローバル変数は1つのワーカーの呼び出ししか数えないので、呼ぶ側ごとの上限は、ワーカーの数だけの別々の上限になります。logハンドラは`access_log`の後に動くので、そのリクエストの行にツールを書けません。chunkedで届く`tools/list`の答えは、ボディフィルタを読まれずに通ります。断るときの答えは、nginxのHTMLのページか、ステータスごとに`error_page`のlocationで返すJSONのボディです。

## v3系でできること

サービスへ中継するlocationが、ボディを読み、accessハンドラで確認し、`mruby_output_body_reader`でサービスの答えを読み、logハンドラの後にログの行を書きます。

- `Nginx::MCP::Request#check`は、ボディを読むサーバーに仕様が求めるとおりに、`MCP-Protocol-Version`、`Mcp-Method`、`Mcp-Name`の各ヘッダをJSON-RPCのボディと比べます。食い違えば、400とエラー-32020(`HeaderMismatch`)を返します。エンドポイントが受け付けないプロトコルのバージョンには、400と-32022を、受け付けるバージョンの一覧と一緒に返します。値は`Nginx::Request#body_json`で読むので、ボディ全体のRubyのStringは作りません。
- `Nginx::MCP::Limit`は、プリンシパルが1つのツールを呼ぶ回数を[shared dict](../../directives/README.md#mruby_shared_dict)で数えます。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。そのため、1つのnginxの全ワーカーが一緒に数えます。上限を超えると、429と`RateLimit`、`RateLimit-Policy`、`Retry-After`(draft-ietf-httpapi-ratelimit-headers-12)を返します。
- `Nginx::MCP::Repeat`は、プリンシパルが同じツールと引数の`tools/call`を繰り返しすぎたときに、429で断ります。数えるのはツールと引数のSHA-256で、引数そのものは残しません。
- `Nginx::MCP::Cache`は、サービスの前の答えが新しいあいだ、つまりその答えの`ttlMs`のあいだ、`server/discover`と`tools/list`に答えます。`cacheScope: "private"`の答えは、同じトークンのリクエストにだけ返します。`mruby_output_body_reader`のコードにする`Nginx::MCP.read_response`が、JSONやSSEのストリームで届いた答えをキャッシュに入れます。
- `Nginx::MCP.log_variables`は、logハンドラの中で、メソッド、ツール、クライアント、結果を、`access_log`が書く変数に入れます。引数の値と結果の中身は入れません。
- `Nginx::MCP.unavailable`は、JSON-RPCのエラーを`Retry-After`と一緒に返します。サービスが[最初のバイトまでのタイムアウト](first-byte-deadline.md)のあいだにレスポンスヘッダを送らなければ504、つながらなければ502、運用者が止めているときは503です。

Rubyのリファレンスの[Nginx::MCP](../../class_and_method/README.md#nginxmcp-module)に、すべてのメソッド、引数、エラーのコードがあります。

## サンプル

ゲートウェイは18239で待ち受け、18243のMCPのサービスの前に立ちます。テストでは、読むツールの`search_documents`と書くツールの`write_note`を持つ文書のサービスの代わりが、18243で答えます。代わりのスクリプトは、テストのファイルの`mcp_backend.rb`です。accessハンドラは、リクエストを確認し、トークンのsubjectからプリンシパルを決め、プリンシパルとツールごとに1時間あたり5回の上限をかけ、同じ呼び出しが1分のうちに3回目になれば断り、答えられるときは`tools/list`にキャッシュから答えます。`/_validate`は、認可サーバーのイントロスペクションのエンドポイントの代わりです。実際の構成では、このlocationが認可サーバーへ中継します。

```sample
label: development
case: test/t/cases/mcp_gateway.rb
conf: test/conf/conf.d/104-mcp-gateway.conf
script: test/html/mcp_gateway_access.rb
script: test/html/mcp_validate.rb
request: test/html/mcp_gateway.request
response: test/html/mcp_gateway.response
```

このリクエストは、`Mcp-Name`では`write_note`を名指し、ボディでは`search_documents`を呼びます。ヘッダだけで振り分けや認可をするゲートウェイなら通してしまうリクエストです。このゲートウェイは、トークンを確かめる前に、400とエラー-32020で答えます。テストケースはこのリクエストを送り、答えを上のレスポンスと比べます。同じ設定で、次のことも確かめます。

- ヘッダがボディと合う呼び出しは、サービスに届きます。`Mcp-Name`がBase64の形`=?base64?...?=`でも届きます。`Mcp-Method`、`Mcp-Name`、`MCP-Protocol-Version`がないか違えば400と-32020を、2026-07-28でないバージョンには400と-32022を、JSONでないボディには400と-32700を返します。
- プリンシパルが1つのツールを呼ぶ6回目は、429と`RateLimit-Policy: "mcp";q=5;w=3600`、`RateLimit: "mcp";a=0;w=SECONDS`、`Retry-After`、エラー-31001を受け取ります。この上限は、1つのnginxの4つのワーカーをまたいでかかります。同時に送った40回の呼び出しのうち、通るのは10回です。
- 同じツールと引数の3回目の呼び出しは、引数のキーの順番が違っても、429と-31002を受け取ります。アクセスログには、呼び出しごとにメソッド、ツール、クライアント、結果の行が残り、引数の値は残りません。
- `tools/list`の答えの`ttlMs`のうちに2回送ったリクエストは、サービスに1回だけ届きます。2回目は、1回目の結果を自分の`id`で受け取ります。`cacheScope: "private"`の答えは、別のトークンには返しません。SSEのストリームで届いた答えは、キャッシュからはJSONで返します。
- 5秒のあいだ何も送らないサービスには、最初のバイトまでのタイムアウトの1秒の後に504を返します。接続を閉じるサービスには502を、サービスを止めるlocationでは503を返します。どれも`Retry-After`とエラー-31003を付けます。

サンプルのアクセスログは、ゲートウェイが繰り返しとして断った呼び出しについて、次の行を書きます。

```text
POST /mcp 429 method=tools/call tool=search_documents client=example-agent/1.0.0 result=-31002 cache=-
```

## 気を<wbr>つけること

- プリンシパルはトークンから決めます。クライアントが付けるヘッダからは決めません。`auth_request`はmrubyのaccessハンドラの後に動くので、確認を動かす時点では、その変数はまだ設定されていません。サンプルのように、accessハンドラの中で`Nginx::Async::HTTP.sub_request`を使い、認可サーバーに問い合わせるlocationでトークンを確かめます。または、それより前のハンドラで確かめ、subjectを`Nginx::Request#store`に入れます。
- `check`が比べるのは、`Mcp-Method`、`Mcp-Name`、`MCP-Protocol-Version`です。`Mcp-Param-*`の各ヘッダは、ツールごとの`x-mcp-header`の印で決まるので比べません。ボディを読むサービスが確かめます。これらのヘッダは、そのまま転送します。
- リビジョン2025-11-25以前のリクエストや、ヘッダのないリクエストのヘッダは、どのサーバーもボディと照合していません。既定のバージョンでは、`check`はこうしたリクエストを-32022で断ります。ヘッダで方針をかける中継に、仕様が求めるとおりです。こうしたクライアントにもまだ応じるエンドポイントは、それらのバージョンを一覧に入れます。そのとき部品はボディだけで判断し、`Mcp-Session-Id`の扱いはサービスに任せます。
- 回数とキャッシュは、1つのnginxの共有メモリにあります。複数のnginxのサーバーは別々に数えます。サーバーをまたぐ上限には外部のストアが要り、それにはngx_mrubyにまだないノンブロッキングのソケットのAPIが要ります。
- 上限の時間枠は固定で、毎時0分に終わります。60秒の枠なら毎分0秒に終わります。そのため、枠の終わりの前後で、プリンシパルは上限の2倍まで送れます。回数を数えるゾーンは`evict`付きで宣言します。ゾーンがいっぱいになったときに、500を返す代わりに古い回数を捨てるためです。
- `mruby_output_body_reader`は、エラーのコードを読むために、`tools/call`の結果も含めて、サービスの答えを`max_size`までメモリに保持します。リーダーは圧縮された答えをデコードせず、`unread`と記録するので、locationで`proxy_set_header Accept-Encoding "";`を設定します。
- キャッシュに入れるのは、ステータスが200で、結果が完了していて、0より大きい`ttlMs`と`cacheScope`を持つ答えだけです。キャッシュから返す答えの`ttlMs`は、残りのミリ秒にします。`inputResponses`や`requestState`付きの再送はキャッシュしません。
- `clientInfo`は、クライアントが自分について名乗る値です。ログには書き、判断には使いません。
- -31001、-31002、-31003は、この部品のコードです。MCP 2026-07-28が定めないコードに求めるとおり、JSON-RPC 2.0が予約する範囲の外にあります。

## この後に<wbr>来るもの

これらの部品は、MCPのサービスを自分で動かす運用者のためのものです。ほかの人が動かすMCPサーバーの前にnginxを置く運用者のために、次の部品を計画しています。どのテナントがどのツールを呼べるかの判断、`Mcp-Param-*`の照合、`tools/list`の答えで定義が変わったツールの停止、MCPの認可が求めるヘッダ付きの拒否の答えです。何を計画していて、どの順で作るかは、[部品の設計](../../proposals/mcp-gateway.md)と[用途の一覧](edge-control.md)にあります。1つのエンドポイントのツールを複数のバックエンドに振り分けるには、`Nginx::MCP::Request`の値で[振り分けのガイド](routing.md)の設定を使います。
