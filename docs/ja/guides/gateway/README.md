# AIゲートウェイの規則をRubyで決める

[トップページ](https://ngx.mruby.org/ja/)のゲートウェイを、手元で動かします。nginxが、2つのモデルAPIと1つのMCPサーバーの手前に立ちます。リクエストをどのモデルAPIへ送るか、キーごとに何トークンまで使えるか、クライアントがどのMCPツールを呼べるかを、1つのRubyのファイル`gateway.rb`で決めます。1行を書き換えると、次のリクエストから変わります。

モデルAPIとMCPサーバーは、同じコンテナの中のモックです。APIキーは要りません。リクエストが外部のプロバイダへ送られることもありません。手元で試すための例で、公開するサービスのための設定ではありません。

## 始める前に<wbr>用意するもの

Composeプラグイン付きのDocker（`docker compose`）、git、curlが必要です。v3系のいちばん新しいプレリリースのイメージを使うので、ビルドはしません。使ったトークン数は、[shared dict](../../../directives/README.md#mruby_shared_dict)に置きます。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。shared dictと、応答からトークン数を読み取るフィルタは、開発中のv3系の機能なので、この例はv2系では動きません。ゲートウェイは、`127.0.0.1`のポート8080だけで待ち受けます。各コマンドの前に`PORT=18080`を書くと、代わりにそのポートを使います。

## ゲートウェイを<wbr>起動する

```console
$ git clone --depth 1 --branch next --filter=blob:none --sparse https://github.com/matsumotory/ngx_mruby.git
$ cd ngx_mruby && git sparse-checkout set examples/gateway && cd examples/gateway
$ docker compose up --wait
```

リクエストは、2つのスクリプトで送ります。`ask.sh`はモデルAPIへ、`mcp.sh`はMCPサーバーへ送ります。スクリプトの後の1つ目の語は、クライアントのキーです。`local-reader`か`local-writer`を書きます。どちらのスクリプトも、応答とステータスを表示します。

## モデルの<wbr>送り先を<wbr>替える

`gateway.rb`に、モデルの表があります。

```ruby
models = {
  "model-a" => "api_a",
  "model-b" => "api_b",
}
```

`model-a`へ送ると、`api_a`が答えます。この行を書き換えると、次の同じリクエストは`api_b`へ届きます。nginxの設定は読み直しません。

```console
$ sh ask.sh local-reader model-a
{"answered_by":"api_a","usage":{"input_tokens":30,"output_tokens":20}}
200
$ sed -i.orig 's/"model-a" => "api_a"/"model-a" => "api_b"/' gateway.rb
$ sleep 1
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
```

Docker Desktopでは、コンテナが前の版のファイルを読むことが少しの間あります。そのため、ここでは書き換えるたびに`sleep 1`を入れています。`sed -i`は新しいファイルを書いてから名前を変えるので、書きかけのファイルが読まれることはありません。ファイルをその場で書き換えるエディターでは、保存している間のリクエストが失敗することがあります。

## トークンの上限を<wbr>超えたら、<wbr>次のリクエストを<wbr>断る

ここでは、1つのキーで1日に200トークンまで使えます（`gateway.rb`の`limits`）。上の応答は、1つにつき50トークンを使いました。nginxは、応答に書いてあるトークン数を数えます。あと2回の応答で上限に達し、その次のリクエストは429になります。このリクエストは、モデルAPIに届きません。

```console
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
$ sh ask.sh local-reader model-a
429
```

上限を上げると、同じキーでまた送れます。

```console
$ sed -i.limit 's/"tokens" => 200/"tokens" => 300/' gateway.rb
$ sleep 1
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
```

## クライアントごとに<wbr>MCPツールを選ぶ

MCPサーバーには、ツールが3つあります。クライアントの`reader`はそのうち2つを、`writer`は3つとも使えます。

```ruby
tools = {
  "reader" => %w[search fetch],
  "writer" => %w[search fetch write],
}
```

`reader`に見えるツールは2つです。`write`の呼び出しは、サーバーに届く前に断られます。`writer`のキーなら、同じ呼び出しが通ります。

```console
$ sh mcp.sh local-reader list
{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":60000,"cacheScope":"private","tools":[{"name":"search","inputSchema":{"type":"object"}},{"name":"fetch","inputSchema":{"type":"object"}}]}}
200
$ sh mcp.sh local-reader call write
{"jsonrpc":"2.0","id":1,"error":{"code":-31006,"message":"The tool is not allowed"}}
403
$ sh mcp.sh local-writer call write
{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"write done"}]}}
200
```

`gateway.rb`が知らないキーは401に、表に無いモデルは403になります。

```console
$ sh ask.sh nobody model-a
401
$ sh ask.sh local-reader model-c
403
```

## 片づける

```console
$ docker compose down
$ mv gateway.rb.orig gateway.rb && rm gateway.rb.limit
```

イメージも消すときは、`docker rmi ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.6-nginx1.31.11`を実行します。

## 自分のサーバーの<wbr>手前で使う

- `nginx.conf`の`api_a`、`api_b`、`mcp_server`のブロックに、自分のサーバーのアドレスを書きます。`$api_key`の`map`には、モデルAPIのキーを、ブロックの名前ごとに書きます。どのAPIにも、自分のキーだけが届きます。`$api_host`の`map`には、APIのホスト名を書きます。locationには`proxy_set_header`を書かないでください。書くと、nginxは`server`ブロックの`proxy_set_header`を使わなくなり、クライアントのキーがAPIへ届きます。
- インターネットにあるプロバイダへ送るときは、locationに`https`と証明書の検証も要ります。全体の設定と、このようなプロキシについてのプロバイダの規約は、[エージェントプロキシのガイド](../agent-proxy.md)にあります。
- `gateway.rb`に、各クライアントのキーをSHA-256にして書きます。
- 通すのは`/v1/responses`と`/mcp`だけで、ほかのパスは404になります。残りはnginxの既定値のままです。1 MBを超えるリクエストは413になり（`client_max_body_size`）、応答は、60秒のあいだ何も届かないと終わります（`proxy_read_timeout`）。
- キーの1日は、最初にトークンを使ったときに始まります（`gateway.rb`の`period`、秒数）。使ったトークン数は、nginxのメモリにあります。再起動すると0に戻ります。トークンは応答が届いたときに数えるので、同時に送ったリクエストは、上限を超えて通ることがあります。
- MCPサーバーが自分でアクセストークンを確かめるときは、[MCPのツールの呼び出しを認可する](../mcp-tool-authorization.md)の部品を使ってください。
- 同じ規則は、ストリーム、上限、断る場合も含めて、`test/t/cases/home_gateway.rb`がngx_mrubyの変更のたびに確かめています。

## ファイル

[`compose.yaml`](../../../../examples/gateway/compose.yaml)がイメージを起動します。[`nginx.conf`](../../../../examples/gateway/nginx.conf)にゲートウェイとモックがあり、MCPサーバーのモックは[`stand_in_mcp.rb`](../../../../examples/gateway/stand_in_mcp.rb)です。[`gateway.rb`](../../../../examples/gateway/gateway.rb)が規則で、[`ask.sh`](../../../../examples/gateway/ask.sh)と[`mcp.sh`](../../../../examples/gateway/mcp.sh)がリクエストを送ります。

```ruby title="gateway.rb"
# The rules of the gateway: which model API gets a request, how many tokens a
# key may use, and which MCP tools a client sees and may call. nginx.conf runs
# this file as the access handler, and nginx reads it for every request, so a
# changed line decides from the next request on, without a reload. To change it,
# write a new file and rename it over this one with mv: then no request reads a
# file that is written in half.

# Model => the upstream block of the model API that gets its requests.
models = {
  "model-a" => "api_a",
  "model-b" => "api_b",
}

# What each key may use in a period of so many seconds. The period starts with
# the first tokens of the key, and one that has begun keeps its length when the
# line changes. A request is refused when the answers before it have used that
# much, so requests that are under way together can go past the limit.
limits = {
  "tokens" => 200,
  "period" => 86400,
}

# Client => the tools of the MCP server that it sees and may call.
tools = {
  "reader" => %w[search fetch],
  "writer" => %w[search fetch write],
}

# SHA-256 of a key => the client that has the key. These two keys are for a
# trial only. For keys of your own, write the SHA-256 here, and not the key.
clients = {
  Digest::SHA256.hexdigest("local-reader") => "reader",
  Digest::SHA256.hexdigest("local-writer") => "writer",
}

r = Nginx::Request.new
scheme, key = r.headers_in["Authorization"].to_s.split(" ", 2)
digest = Digest::SHA256.hexdigest(key.to_s)
client = clients[digest] if scheme == "Bearer"
if client.nil?
  r.headers_out["WWW-Authenticate"] = "Bearer"
  return Nginx.return(Nginx::HTTP_UNAUTHORIZED)
end

# A request to a model API. The filters of its location add the tokens of the
# answer to the count of the key. To let a request pass, the script names its
# upstream block at the end, here and for the MCP server.
if r.uri != "/mcp"
  count = "tokens:#{digest}"
  if Nginx::SharedDict["home_gateway"].get(count).to_i >= limits["tokens"]
    return Nginx.return(Nginx::HTTP_TOO_MANY_REQUESTS)
  end

  model = r.body_json("model", reject_case_variants: true) rescue nil
  return Nginx.return(Nginx::HTTP_FORBIDDEN) if models[model].nil?

  raise ArgumentError, "the period is a number of seconds" unless limits["period"] > 0

  r.store[:count] = [count, limits["period"]]
  Nginx::Var.new.upstream = models[model]
  return
end

# A request to the MCP server, whose headers agree with its body.
mcp = Nginx::MCP::Request.current
return unless mcp.check

# A call of a tool that the client does not have ends here, with 403. Any
# other call goes on to the server. The policy is made for each request,
# because the table may have changed since the last one.
policy = Nginx::MCP::Policy.new(tools)
if %w[tools/call server/discover].include?(mcp.rpc_method)
  Nginx::Var.new.upstream = "mcp_server" if policy.check(client, mcp)
  return
elsif mcp.rpc_method != "tools/list"
  return Nginx::MCP.method_not_found
end

# The list of tools: ask the server, in JSON or in an SSE stream, and answer
# with the tools of the client. The list depends on the key, so it is private.
names = %w[Content-Type Accept MCP-Protocol-Version Mcp-Method]
res = Nginx::Async::HTTP.sub_request("/_tools",
  method: "POST",
  headers: names.map { |name| [name, r.headers_in[name]] }.to_h,
  body: r.body)
answer = JSON.parse(res.body) rescue
  Nginx::MCP.sse_message(res.body, mcp.id)
list = answer["result"] if answer.is_a?(Hash)
unless list.is_a?(Hash) && list["tools"].is_a?(Array)
  return Nginx::MCP.answer(502, Nginx::MCP::SERVICE_UNAVAILABLE,
    "The MCP server gave no list of tools")
end
list["tools"] = list["tools"].select do |tool|
  policy.allow?(client, tool["name"])
end
list["cacheScope"] = "private"
Nginx::MCP.reply(200, JSON.generate(
  "jsonrpc" => "2.0", "id" => mcp.id, "result" => list), "ok")
```
