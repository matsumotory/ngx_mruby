# モデルAPIの設定例

モデルAPIを中継する処理を、リクエストが進む順に3つの段階で読みます。

1. [モデル名で転送先を選ぶ](#1-モデル名で転送先を選ぶ)：要求されたモデルを確認し、upstreamを選びます。
2. [ストリームの使用量を読む](#2-ストリームの使用量を読む)：nginxがレスポンスを中継する間に、トークン数を読みます。
3. [使用量をキーに加算する](#3-使用量をキーに加算する)：取得した使用量を集計し、次のリクエストで予算を確認します。

**開発版です。** このページは、ngx_mruby v3系の開発ブランチ`next`から抜粋しています。モデルAPIの中継はv3.0.0-beta.1から試せます。`next`ではプロンプトキャッシュの使用量も集計し、使用量を計測するために非圧縮のレスポンスを要求します。現在の安定版はv2系です。

1番目と3番目はリファレンス実装のプロキシ、2番目はMessages APIを中継する独立した結合テストの例です。抜粋では周囲の宣言や初期化を省いています。各節の末尾から完全な設定とテストを確認できます。プロキシを動かす手順は、[モデルAPIの中継](agent-proxy.md)にあります。

## 1. モデル名で転送先を選ぶ

クライアントキーごとに、利用を許可するモデルを設定します。accessハンドラはJSONボディの`model`を読み、モデルの設定とキーの許可を確認して、`proxy_pass`が使うupstreamの変数を設定します。

リファレンス実装の`nginx.conf`では、次のlocationでボディを読んでから`AgentProxy.admit`を呼びます。

```nginx title="nginx.conf"
location = /v1/responses {
    mruby_enable_read_request_body on;
    mruby_access_handler_code 'AgentProxy.admit(Nginx::Request.new)';
    proxy_pass $agent_upstream;
}
```

`AgentProxy.admit`のうち、モデルを読み取って確認する部分です。完全なハンドラはキーの認証と予算の確認も行い、その後で`route`がupstreamとプロバイダの認証情報を設定します。

```ruby title="proxy.rb"
model = begin
  r.body_json('model')
rescue Nginx::JSONError
  return reject(r, 400, 'the request body is not valid JSON with one model')
end
return reject(r, 400, 'the request body has no model') unless model.is_a?(String)

spec = MODELS[model]
unless spec && spec['api'] == r.uri && client['models'].include?(model)
  return reject(r, 403, "this key may not use the model on #{r.uri}")
end
# …
route(r, spec['provider'])
```

JSONが不正な場合や、文字列のモデル名がない場合は400を返します。未登録のモデル、APIのパスに合わないモデル、キーに許可していないモデルには403を返します。受け付けたリクエストには、受信したクライアントキーの代わりに、転送先用に設定された認証情報を使います。

<nav class="example-sources" aria-label="振り分けの出典">
<ul>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/nginx.conf#L115-L119">nginxの設定</a></li>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/proxy.rb#L51-L79">Rubyのソース</a></li>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/t/cases/agent_reference.rb">結合テスト</a></li>
</ul>
</nav>

## 2. ストリームの使用量を読む

この独立した結合テストでは、Messages APIを中継します。nginxは各イベントを変更せずに転送し、Rubyのイベントフィルタが`message_start`から入力トークン数、`message_delta`からその時点までの出力トークン数を読みます。

locationには、読み取る2つのイベント名を指定します。upstreamは手元のモックです。完全なテスト設定には、フィルタで使う変数の宣言とアクセスログの設定もあります。

```nginx title="nginx.conf"
location /v1/messages {
    proxy_buffering off;
    proxy_pass http://127.0.0.1:18226;
    mruby_output_event_filter build/nginx/html/guide_event_filter.rb cache
        events=message_start,message_delta;
}
```

`message_delta`の値は、メッセージ全体の累計です。イベントが届くたびに加算するのではなく、最新の出力トークン数を変数へ代入します。

```ruby title="guide_event_filter.rb"
e = Nginx::Filter::Event.new
v = Nginx::Var.new
case e.name
when "message_start"
  v.input_tokens = e.json("message", "usage", "input_tokens").to_s
when "message_delta"
  # The usage of message_delta counts the output of the whole message.
  v.output_tokens = e.json("usage", "output_tokens").to_s
end
```

テストでは、4つのイベントがそのままクライアントに届き、アクセスログに期待するトークン数が残ることを確かめます。イベントフィルタはストリームを読み取るもので、イベントの変更や停止はできません。圧縮されたレスポンスのデコードもしません。完全な例とイベントのサイズ上限、非圧縮のレスポンスを要求する設定は、[SSEから使用量を読む](event-filter.md)にあります。

<nav class="example-sources" aria-label="使用量の読み取りの出典">
<ul>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/conf/conf.d/85-guide-event-filter.conf#L14-L19">nginxの設定</a></li>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/html/guide_event_filter.rb#L5-L13">Rubyのソース</a></li>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/t/cases/guides.rb">結合テスト</a></li>
</ul>
</nav>

## 3. 使用量をキーに加算する

shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。リファレンス実装では、`http`ブロックで`agent_usage`を宣言し、serverのlogハンドラから`AgentProxy.charge`を呼びます。

```nginx title="nginx.conf"
mruby_shared_dict agent_usage 1m;
# …
mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';
```

完全なハンドラは、取得した使用量と`tables.rb`の設定単価から、入力・出力トークン数と概算費用を計算します。次の部分で、クライアントキーごとのカウンタに加算します。logハンドラが動くのは、nginxがアクセスログを書く前です。

```ruby title="proxy.rb"
v.agent_micro_usd = micro_usd.to_s
dict = Nginx::SharedDict['agent_usage']
dict.incr("tokens:#{store[:client]}", total_input + output, BUDGET_PERIOD)
dict.incr("micro_usd:#{store[:client]}", micro_usd, BUDGET_PERIOD)
```

次のリクエストでは、accessハンドラがカウンタを確認します。トークン数か金額の予算に達したキーには429を返します。集計は1ホスト内で、使用量のイベントを取得できたリクエストが対象です。処理中のリクエストによって予算を超える場合があります。金額は設定単価から計算した概算で、プロバイダの請求額ではありません。

<nav class="example-sources" aria-label="集計の出典">
<ul>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/nginx.conf">nginxの設定</a></li>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/proxy.rb#L193-L196">Rubyのソース</a></li>
<li><a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/t/cases/agent_reference.rb">結合テスト</a></li>
</ul>
</nav>

## プロキシを動かす

[リファレンス実装のDockerの手順](../../../examples/agent-proxy/README.md)では、完全な設定を起動し、モックのプロバイダへリクエストを送れます。アクセスログの確認、キーの予算を使い切ったときの応答、別のupstreamへの転送も試せます。

周囲の設定や現在の制限は、[モデルAPIの中継](agent-proxy.md)で確認できます。抜粋で使うAPIについては、[JSONボディから値を読む](body-json.md)と[SSEから使用量を読む](event-filter.md)へ進んでください。
