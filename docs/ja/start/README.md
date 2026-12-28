# はじめに

手元のプロキシから2つのモックAPIへリクエストを送ります。Rubyを編集して、同じリクエストの転送先を変えます。リクエストごとの転送先は、アクセスログで確かめます。プロバイダのアカウントやAPIキーは不要です。モックは転送先と認証情報の確認用で、文章生成やLLMへの接続は行いません。

これは<strong>v3系の開発ブランチ<code>next</code></strong>を試す構成です。リリース済みのv3系のイメージや本番用の設定ではありません。基本的なRubyのレスポンスハンドラを試す`/hello`も残しています。

## 始める前に<wbr>用意するもの

Composeプラグイン付きのDocker（`docker compose`）、git、curl、ネットワーク接続が必要です。初回はソースからnginxとmrubyをビルドします。nginxはnginx.orgから、`build_config.rb.lock`で固定したgemはGitHubから取得します。以降はイメージを再利用します。v3系のプレリリースには、ビルドの要らないイメージがあります（[イメージで導入する](../install/README.md#イメージで導入する)）。この例は`next`を試すので、手元のソースからビルドします。

[`compose.yaml`](../../../examples/start/compose.yaml)のポート8080は`127.0.0.1`だけで公開します。2つのモックAPIはコンテナ内のループバックで待ち受け、ホストには公開しません。キーはすべて公開のデモ用文字列です。公開サービスでは使用しないでください。

## ローカルプロキシを<wbr>起動する

```console
$ git clone --depth 1 --branch next https://github.com/matsumotory/ngx_mruby.git
$ cd ngx_mruby/examples/start
$ docker compose up --build --wait
```

`--wait`はヘルスチェック用の`/hello`の応答を待ちます。振り分けは次のリクエストで確認します。以降も例のディレクトリで実行します。

<a id="model-routing"></a>

## モデルで<wbr>転送先を選ぶ

ローカルの利用者キーを付けてモデルAを送ります。nginxはキーを確認し、`route.rb`の対応表からモデルを探し、利用者の認証情報を置き換えてボディを転送します。モックの応答は転送先を示し、利用者キーではなく、その転送先専用の認証情報を受け取ったことを確認します。

`client.conf`にローカルURLとデモ用ヘッダをまとめています。以下のコマンドではモデルを変えます。設定全文は後半にあります。

```console
$ curl -K client.conf -d '{"model": "mock-model-a"}'
{
  "upstream":"a",
  "model":"mock-model-a",
  "credential_replaced":true
}
```

`model`だけを変更してAPI Bを選びます。URLと利用者キーは同じです。

```console
$ curl -K client.conf -d '{"model": "mock-model-b"}'
{
  "upstream":"b",
  "model":"mock-model-b",
  "credential_replaced":true
}
```

この例で確認するのはモデルの振り分けと認証情報の差し替えです。API形式の変換、実プロバイダとの接続試験、LLMによる生成は行いません。ストリーム中継や同時実行制限と、それらを確かめる別の結合テストは、[モデルAPIの中継のガイド](../guides/agent-proxy.md)を参照してください。

## リクエストを変えずに<wbr>転送先を変える

対応表で、モデルAの転送先と、その転送先へ送る認証情報を**両方**変更します。コマンドは元のファイルを`route.rb.orig`に保存します。マウントされたRubyハンドラには`cache`を指定していないため、次のリクエストで変更を読み取り、nginxの設定のリロードは不要です。Docker Desktop for Macでは、ホストで変更したファイルを、コンテナが少しの間だけ変更前の内容で読むことがあります。そのため、この節のコマンドは、ファイルを変更するたびに`sleep 1`で1秒待ってから、次のリクエストを送ります。Linuxで直接動くDocker Engineでは、変更はすぐにコンテナから見えます。

```console
$ sed -i.orig 's/local_api_a/local_api_b/;s/upstream-a/upstream-b/' route.rb
$ sleep 1
$ curl -K client.conf -d '{"model": "mock-model-a"}'
{
  "upstream":"b",
  "model":"mock-model-a",
  "credential_replaced":true
}
```

リクエストは`mock-model-a`のままですが、応答は`upstream: b`になります。元の対応表を戻し、同じリクエストが再びAへ届くことを確認します。

```console
$ mv route.rb.orig route.rb
$ sleep 1
$ curl -K client.conf -d '{"model": "mock-model-a"}'
{
  "upstream":"a",
  "model":"mock-model-a",
  "credential_replaced":true
}
```

## 拒否するリクエストを<wbr>確認する

利用者キーがない、または未知のキーなら401、対応表にないモデルなら403、不正なJSONなら400です。`model`が2回現れるボディや、大文字と小文字の違う形でも現れるボディにも、400を返します。これらのリクエストはプロキシで終了し、モックAPIへは届きません。

```console
$ curl -sS localhost:8080/v1/responses -d '{}' -o /dev/null -w '%{http_code}\n'
401
$ curl -K client.conf -o /dev/null -w '%{http_code}\n' -d '{"model": "unknown"}'
403
$ curl -K client.conf -o /dev/null -w '%{http_code}\n' -d '{'
400
$ curl -K client.conf -o /dev/null -w '%{http_code}\n' -d '{"model": "mock-model-a", "Model": "unknown"}'
400
```

<a id="write-the-route-into-the-access-log"></a>

## 転送先を<wbr>アクセスログに書く

`/v1/responses`には、logハンドラの`log.rb`と専用の`log_format`があります。nginxはリクエストの終わりにlogハンドラを動かします。その時点では、リクエストを拒否したか、upstreamへの接続を始めたかが決まっています。`log.rb`はリクエストのID、モデル、転送先をnginxの変数に代入し、`access_log`はその値を同じリクエストの行に書きます。[プロキシを起動した](#ローカルプロキシを起動する)状態で、`X-Request-Id`でIDを送り、コンテナの出力からその行を探します。

```console
$ curl -K client.conf -H 'X-Request-Id: req-1' -d '{"model": "mock-model-a"}' -o /dev/null
$ docker compose logs --no-log-prefix nginx | grep req-1
{"id":"req-1","model":"mock-model-a","upstream":"local_api_a","status":200}
```

拒否したリクエストの行も残ります。upstreamへの接続を始めていないので、`log.rb`はモデルと転送先に`none`を代入します。

```console
$ curl -K client.conf -H 'X-Request-Id: req-2' -d '{"model": "unknown"}' -o /dev/null
$ docker compose logs --no-log-prefix nginx | grep req-2
{"id":"req-2","model":"none","upstream":"none","status":403}
```

v2系では、logハンドラが動く前に`access_log`が行を書くため、同じ設定でもID、モデル、転送先は空になります。[v3系で順序がどう変わったか](../../releases/v3.0.0.ja.md#access_logがmrubyのlogハンドラが設定した変数と送ったステータスを書く770)は、リリースノートにあります。

## 実行する<wbr>ファイル

`nginx.conf`はaccessハンドラ、logハンドラ、名前付きupstream、モックのエンドポイントを接続します。基本の`/hello`ハンドラも残しています。このフォルダはコンテナ内へ読み取り専用でマウントされるため、ファイルはホストの側で編集してください。

```text title="client.conf"
# Local demonstration credentials, not for a public service.
url = "http://localhost:8080/v1/responses"
header = "Content-Type: application/json"
header = "Authorization: Bearer local-client"
silent
show-error
```

```nginx title="nginx.conf"
# Local examples: one proxy and two mock APIs inside the container.
user nobody nogroup;
worker_processes 1;
error_log /dev/stderr;

events {
    worker_connections 64;
}

http {
    access_log /dev/stdout;

    # The log line of /v1/responses. log.rb assigns the $log_* variables.
    log_format route escape=json
        '{"id":"$log_id","model":"$log_model",'
        '"upstream":"$log_upstream","status":$status}';

    upstream local_api_a { server 127.0.0.1:8081; }
    upstream local_api_b { server 127.0.0.1:8082; }

    server {
        listen 8080;

        location /hello {
            mruby_content_handler /example/hello.rb;
        }

        location = /v1/responses {
            set $selected_model "";
            set $selected_backend "";
            set $upstream_credential "";
            set $log_id "";
            set $log_model "";
            set $log_upstream "";
            access_log /dev/stdout route;
            mruby_enable_read_request_body on;
            mruby_access_handler /example/route.rb;
            mruby_log_handler /example/log.rb;
            proxy_http_version 1.1;
            proxy_set_header Connection close;
            proxy_set_header Authorization $upstream_credential;
            proxy_set_header x-api-key "";
            proxy_buffering off;
            proxy_pass http://$selected_backend;
        }
    }

    server {
        listen 127.0.0.1:8081;
        location = /v1/responses {
            mruby_enable_read_request_body on;
            mruby_content_handler /example/mock.rb;
        }
    }

    server {
        listen 127.0.0.1:8082;
        location = /v1/responses {
            mruby_enable_read_request_body on;
            mruby_content_handler /example/mock.rb;
        }
    }
}
```

`route.rb`はローカルのキーを確認し、転送先と認証情報を選びます。nginxの変数を通して、その値を`proxy_pass`と`proxy_set_header`に渡します。

```ruby title="route.rb"
# Local demonstration credentials. Never use these values for a public service.
r = Nginx::Request.new
v = Nginx::Var.new

if r.headers_in["Authorization"] != "Bearer local-client"
  Nginx.return Nginx::HTTP_UNAUTHORIZED
else
  routes = {
    "mock-model-a" => ["local_api_a", "Bearer local-upstream-a"],
    "mock-model-b" => ["local_api_b", "Bearer local-upstream-b"]
  }
  begin
    # An API could read another model from a body that also has a "Model", so
    # reject_case_variants refuses it, as a body that has "model" twice.
    model = r.body_json("model", reject_case_variants: true)
    route = routes[model]
    if route
      v.selected_model = model
      v.selected_backend = route[0]
      v.upstream_credential = route[1]
      Nginx.return Nginx::DECLINED
    else
      Nginx.return Nginx::HTTP_FORBIDDEN
    end
  rescue Nginx::JSONError
    Nginx.return Nginx::HTTP_BAD_REQUEST
  end
end
```

`log.rb`は、クライアントが送ったIDを使います。IDがないときは、nginxの`$request_id`を使います。nginxがupstreamへの接続を始めなかったとき、`$upstream_status`は空です。たとえば、`route.rb`がリクエストを拒否したときと、`route.rb`に書いた転送先の名前が`nginx.conf`の`upstream`に無く、502になったときです。

```ruby title="log.rb"
# The log handler of /v1/responses. On v3 it runs before access_log, which
# then writes the variables that this handler assigns.
r = Nginx::Request.new
v = Nginx::Var.new

# The id that the client sent, or nginx's own id of the request.
id = r.headers_in["X-Request-Id"].to_s
v.log_id = id.empty? ? v.request_id : id

# $upstream_status is empty when nginx did not start to connect to an upstream,
# as for a request that route.rb rejected.
routed = !v.upstream_status.to_s.empty?
v.log_model = routed ? v.selected_model : "none"
v.log_upstream = routed ? v.selected_backend : "none"
```

`mock.rb`はAPI AまたはBが受け取ったリクエストを報告します。認証情報そのものは返さず、一致したかどうかを真偽値で返します。

```ruby title="mock.rb"
# These local mocks report the selected route; they do not call an LLM.
r = Nginx::Request.new
v = Nginx::Var.new
name = v.server_port == "8081" ? "a" : "b"
body = JSON.parse(r.body)
r.headers_out["Content-Type"] = "application/json"
Nginx.rputs JSON.pretty_generate({
  "upstream" => name,
  "model" => body["model"],
  "credential_replaced" => r.headers_in["Authorization"] == "Bearer local-upstream-#{name}"
})
```

## 基本のレスポンス<wbr>ハンドラを試す

`hello.rb`はnginxのワーカー内でRubyを動かし、upstreamを使わずにレスポンスを書きます。挨拶を変更してもう一度リクエストを送り、その後で元へ戻します。`sleep 1`は、[転送先を変える手順](#リクエストを変えずに転送先を変える)と同じく、変更がコンテナに届くのを待ちます。

```ruby title="hello.rb"
# The content handler of the start page (examples/start/nginx.conf).
r = Nginx::Request.new
name = r.var.arg_name.to_s
name = "world" if name.empty?
r.content_type = "text/plain"
Nginx.rputs "Hello, #{name}! hello.rb answered #{r.method} #{r.uri}.\n"
```

```console
$ curl -sS 'http://localhost:8080/hello?name=Ruby'
Hello, Ruby! hello.rb answered GET /hello.
$ sed -i.orig 's/Hello/Good morning/' hello.rb
$ sleep 1
$ curl -sS 'http://localhost:8080/hello?name=Ruby'
Good morning, Ruby! hello.rb answered GET /hello.
$ mv hello.rb.orig hello.rb
$ sleep 1
$ curl -sS 'http://localhost:8080/hello?name=Ruby'
Hello, Ruby! hello.rb answered GET /hello.
```

## 設定の変更を<wbr>反映する

キャッシュしないRubyハンドラは、次のリクエストでファイルを読みます。`nginx.conf`や`cache`付きのRubyハンドラを変更した場合は、設定を検証してリロードします。以下はこのイメージ内のパスです。

```console
$ docker compose exec -T nginx /usr/local/nginx/sbin/nginx -t -c /example/nginx.conf
$ docker compose exec -T nginx /usr/local/nginx/sbin/nginx -s reload -c /example/nginx.conf
$ curl -sS 'http://localhost:8080/hello?name=Ruby'
Hello, Ruby! hello.rb answered GET /hello.
$ curl -K client.conf -d '{"model": "mock-model-a"}'
{
  "upstream":"a",
  "model":"mock-model-a",
  "credential_replaced":true
}
```

本番の設定では[コンパイル済みコードのキャッシュ](../../directives/README.md#caching-compile-code)を使い、リクエストごとのファイル読み取りを避けてください。mrbgemやビルドオプションの変更には、リロードだけでなくイメージの再ビルドが必要です。

## 試用を<wbr>終了する

```console
$ docker compose down
```

起動やヘルスチェックに失敗した場合は`docker compose logs nginx`を確認します。ベースイメージのメタデータ取得やダウンロードの失敗は、nginx起動前のレジストリやネットワークの問題で、この例が返した応答ではありません。

## 自分のアプリに<wbr>組み込む

- [モデルAPIの中継](../guides/agent-proxy.md)：認証、モデルの振り分け、同時実行制限、ストリーム中継のテストと今後の計画。
- [インストール](../install/README.md)：既存環境のnginxバージョンとビルドオプションに合わせて、静的または動的モジュールを作成。
- [ディレクティブ](../../directives/README.md)：nginxがRubyを実行するフェーズを選択。
- [リクエストのフェーズ](../concepts/request-phases.md)：1つのリクエストが通るハンドラの順序。

公式nginxのパッケージやイメージにngx_mrubyは含まれません。`--with-compat`も任意のnginxバージョンとの互換性は保証しません。Mac上でのLinuxコンテナの動作と、ネイティブmacOSビルドの検証は別です。

`examples`ワークフローは対象コミットごとに、このページのコマンドを実行して出力を比較します。利用するリビジョンのrunを確認してください。以前のrunだけでは変更後の手順が動く証拠になりません。従来のHelloだけの例は、2026-10-29のGitHub `ubuntu-24.04` runner（Docker Engine 28.0.4、Compose 2.38.2）で170秒でした。これは過去のビルド記録で、現在の所要時間、振り分けの実行、arm64の動作を保証するものではありません。
