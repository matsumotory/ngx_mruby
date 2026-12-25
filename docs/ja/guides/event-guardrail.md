# ストリーミングにガードレールを付ける

v3.0.0で入る機能です。v3.0.0-rc.5から試せます。モデルAPIのレスポンスや、MCPサーバーが返すツールの結果は、SSE(server-sent events)のイベントとしてストリーミングで届きます。その中の番号を伏せたり、禁止した語が出たところでレスポンスを終えたりするには、イベントがクライアントに届く前に、ゲートウェイで処理する必要があります。

v2系のRubyでは、これができません。`mruby_output_body_filter`は、ストリームを読まずに通すからです。v3系の[`mruby_output_event_filter`](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)は、ストリームをイベントごとに読みます。[`change`](../../directives/README.md#the-parameter-change)を付けると、イベントを送る前にコードを動かします。コードは、イベントのデータを置き換える(`#data=`)、イベントを送らない(`#delete`)、前に別のイベントを送る(`#insert`)、最後のイベントを送ってレスポンスを終える(`#finish`)、のどれも行えます。

## 検査されずに<wbr>通るもの

ガードレールで止められるのは、ガードレールが見たものだけです。次のものは、イベントフィルタには見えません。

- **ストリームでないレスポンス**：モデルAPIは、`"stream": true`の無いリクエストに、1つのJSONのボディで答えます。MCPサーバーは、どのリクエストにもJSONのボディで答えることがあります。こうしたレスポンスは、検査されずにクライアントへ届きます。2つ目と3つ目のサンプルは、ストリームを求めないリクエストを、次のaccessハンドラで拒否します。

  ```ruby
  stream = begin
             Nginx::Request.new.body_json("stream", reject_case_variants: true)
           rescue Nginx::JSONError
             nil
           end
  Nginx.return Nginx::HTTP_BAD_REQUEST unless stream == true
  ```

  `reject_case_variants: true`を付けると、`"Stream"`のように大文字と小文字の違う名前があるボディも拒否します。名前の大文字と小文字を区別しないAPIは、その値を読むからです。

  MCPサーバーがどちらの形で答えるかは、リクエストからは分かりません。JSONのレスポンスは、ヘッダに長さがあれば、同じlocationの[`mruby_output_body_filter`](body-filter.md)で変えられます。
- **`events=`に指定していないイベント**：APIは、同じテキストを別の名前のイベントでもう一度送ることがあります。Responses APIは、差分で送ったテキストを、`response.output_text.done`、`response.content_part.done`、`response.output_item.done`、`response.completed`でも送ります。テキストを検査するなら、これらを全部指定します。
- **コードが読まない部分**：コードがレスポンスのテキストだけを読む場合、ツール呼び出しの引数などは検査されません。

ストリームは見えているのに検査できないときは、フィルタがレスポンスを止めます。[検査できないとき](#検査できないとき)で説明します。

## 値を伏せる

MCPサーバーは、ストリームのメッセージを、名前の無いイベントで1つずつ送ります。フィルタの設定では、名前の無いイベントを`message`と指定します。コードは、メッセージの中のカード番号を伏せ字に置き換えます。カード番号の無いイベントは、届いたまま送ります。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/115-guide-event-mask.conf
script: test/html/guide_event_mask.rb
request: test/html/guide_event_mask.request
response: test/html/guide_event_mask.response
```

このコードが調べるのは、JSONの値ではなく、JSONの文字列そのものです。サーバーが数字をエスケープ(`\u0031`)で書くと、見つけられません。どの書き方でも見つける必要があるなら、`JSON.parse`で値を読んで調べます。`id`があってデータが空の最初のイベントは、リビジョン2025-11-25のサーバーが、クライアントが再接続できるように送るものです。

## 語が出たら<wbr>レスポンスを<wbr>終える

Chat Completions APIはテキストを細かく分けて送るので、1つの語が2つのイベントに分かれることがあります。コードは、直前までのテキストの末尾を`Nginx::Request#store`に残し、新しく届いたテキストとつないで語を探します。見つけたら、`finish_reason`が`content_filter`の最後のチャンクと`[DONE]`を送ります。クライアントには完結したレスポンスが届きます。nginxは、残りを読まずにモデルAPIとの接続を閉じます。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/116-guide-event-stop.conf
script: test/html/guide_event_one_choice.rb
script: test/html/guide_event_stop.rb
request: test/html/guide_event_stop.request
response: test/html/guide_event_stop.response
```

語の前半の`Blue`は、前のイベントで届いていたので、クライアントに送られています。次のサンプルでは、これも送りません。`[DONE]`はJSONではないので、コードは`[DONE]`を読み飛ばします。`#json`で読むと例外になり、レスポンスが止まります。コードが読むのは、各チャンクの先頭の`choices`だけです。`n`が1より大きいと、複数の`choices`のチャンクが交互に届くので、accessハンドラは、そうしたリクエストを拒否します。1より大きい`n`を許すゲートウェイでは、`choices`ごとにテキストの末尾を残します。

## 検査が終わるまで<wbr>テキストを<wbr>送らない

フレーズの一部もクライアントに届かないようにするには、テキストのイベントを送らずにためておきます。コードは、届いたイベントを`#delete`で止め、データをstoreに残します。その後にフレーズと同じ長さのテキストが届いたら、`#insert`で送ります。テキストは`content_block_stop`で終わるので、残りはその前に送ります。テキストの間に、`citations_delta`のような別の種類の差分が届くこともあります。コードは、これもテキストの無い差分としてためます。順番は変わらず、前後に分かれたフレーズも見つかります。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/117-guide-event-phrase.conf
script: test/html/guide_event_stream_only.rb
script: test/html/guide_event_phrase.rb
request: test/html/guide_event_phrase.request
response: test/html/guide_event_phrase.response
```

フレーズが見つかったときにためていたイベントは送らないので、フレーズの直前の数語も届かないことがあります。クライアントにテキストが届くのは、モデルAPIが送ったときよりも、フレーズの文字数の分だけ遅くなります。コードは、コンテンツブロックを1つずつ別に検査します。あるブロックで始まり、次のブロックで終わるフレーズは見つけられません。[引用](https://platform.claude.com/docs/en/build-with-claude/citations)の付いたレスポンスには、テキストのブロックが複数あります。引用を許すゲートウェイでは、ブロックをまたいでテキストをためる必要があります。

テストでは、MCPサーバーとモデルAPIの代わりのserverが応答します。このserverは、リクエストのテキストを`|`で区切って、そのまま返します。テストケースは、レスポンスを上に載せたものと比べます。さらに、語やフレーズの無いテキストが全部順番どおりに届くこと、語とフレーズがどこで分かれても、間に`citations_delta`があっても見つかること、`"stream": true`の無いリクエストと、`n`に1以外を指定したリクエストが400になることも確かめます。本物のモデルAPIとMCPサーバーを使うテストはありません。

## 各APIの<wbr>最後の<wbr>イベント

`#finish`は、HTTPのレスポンスを終わらせます。レスポンスが終わったことをAPIのクライアントに伝えるのは、その前に送るイベントです。フィルタはどのAPIも知らないので、イベントはコードが渡します。次の表は、各APIのドキュメントとクライアントライブラリのソースの記述を、2026-12-22と2026-12-23に読んでまとめたものです。これらのイベントをクライアントライブラリで受け取って確かめてはいません。使うクライアントで試してください。

| API | 最後のイベント | 出典の記述 |
|---|---|---|
| Chat Completions API | 終わっていない`choices`ごとに`finish_reason`が`content_filter`のチャンク、その後に`[DONE]` | [APIの定義](https://github.com/openai/openai-openapi)では、`content_filter`は省いた内容があることを、`[DONE]`はストリームの終わりを表します。 |
| Responses API | `response.incomplete`。`response`の`status`は`incomplete`、`incomplete_details`は`{"reason": "content_filter"}` | [APIの定義](https://github.com/openai/openai-openapi)では、どのイベントにも`sequence_number`があり、このイベントは`response`のオブジェクト全体を持ちます。`response.created`のオブジェクトをstoreに残しておけば使えます。 |
| Messages API | 終わっていないブロックの`content_block_stop`、`stop_reason`のある`message_delta`、`message_stop` | API自身が拒否するときも、この形で終わります。`stop_reason`は`refusal`で、`stop_details`が付きます([ストリーミングの拒否](https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/handle-streaming-refusals))。 |
| Gemini APIの`streamGenerateContent`(`alt=sse`) | 候補に`SAFETY`などの`finishReason`があるチャンク | [リファレンス](https://aistudio.google.com/api-reference/generate-content)によると、`finishReason`が空の間は、モデルは止まっていません。ストリームの終わりを表すイベントの記述はありません。 |
| MCPのStreamable HTTP | リクエストの`id`を持つJSON-RPCのレスポンス(結果かエラー) | ストリームは、レスポンスの後に終わるべきとされています(リビジョン[2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)と[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http))。 |

- クライアントは、終わった理由を見て動くことがあります。Messages APIのクライアントライブラリは、[フォールバック](https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/client-side-fallback)を設定してあると、`refusal`の後に別のモデルへリクエストを送ります。
- リビジョン2025-11-25のMCPのクライアントは、リクエストのレスポンスを受け取れなかったとき、`Last-Event-ID`を付けたGETでストリームを再開できます。サーバーは、拒否したイベントをもう一度送るかもしれません。`#finish`にはリクエストへの結果かエラーを必ず渡し、GETにも同じフィルタを効かせてください。
- `#finish`の後、upstreamとの接続は閉じます。リビジョン2026-07-28のMCPサーバーは、これをリクエストの取り消しとして扱います。リビジョン2025-11-25では、取り消しとして扱うべきではないとされています。そのため、ツールが動き続けることがあります。

## 検査できないとき

フィルタは、圧縮されたストリーム、ストリームの一部(ステータス206)、複数の範囲を返すレスポンス(ステータス206で、メディアタイプが`multipart/byteranges`)、`max_size=`(既定は1 MiB)より大きいイベントを検査できません。コードが例外を起こしたときも、検査できたことにはなりません。既定の`on_error=stop`では、検査できなかったものを通しません。

- レスポンスのヘッダを送る前なら、クライアントに502を返します。元のレスポンスのヘッダは付きません。ハンドラが出力したレスポンスでも、upstreamのレスポンスと同じで、`error_page`で扱えます。
- 送った後なら、問題のイベントより前のイベントまでを送り、レスポンスを途中で切ります。HTTP/1.1では最後のチャンクを送らずに接続を閉じ、HTTP/2とHTTP/3ではストリームをリセットします。HTTP/1.0のクライアントと、`chunked_transfer_encoding off`のlocationのクライアントは、途中で切れたことを見分けられません。

nginxは、理由をエラーログに`error`レベルで書きます。アクセスログでは、`$mruby_event_end`が`error`になります(`#finish`の後は`finish`です)。`on_error=pass`にすると、イベントやレスポンスを届いたまま送ります。ガードレールが働かなかったことは、ログにしか残りません。

そのため、コードに誤りがあると、問題の無いレスポンスも途中で切れます。失敗したときにもレスポンスを普通に終わらせたいなら、コードの中で例外をrescueし、`#finish`を呼びます。

## 気を<wbr>つけること

- サンプルのように、`proxy_set_header Accept-Encoding "";`を設定します。これが無いと、圧縮を受け付けるクライアントへのストリームをupstreamが圧縮することがあり、クライアントには502が返ります。
- `proxy_set_header Range "";`と`proxy_set_header If-Range "";`も設定します。レスポンスの一部を求めるクライアントにも、全体が届くようになります。これが無いと、upstreamがストリームの一部か、複数の範囲を返したときに、クライアントには502が返ります。複数の範囲を返すレスポンスのヘッダからは、何の一部かが分かりません。そのため、ストリームでなくても拒否します。
- `proxy_buffering off`を設定します。イベントを、届いた順にすぐクライアントへ送るためです。
- レスポンスの使用量は最後のほうのイベントに入っているので、`#finish`の後は届きません。3つ目のサンプルは、出力トークン数として0を送ります。使用量の台帳には、見えた分か、見積もりを記録します。プロバイダが何に課金するかは、プロバイダの決めることです。
- `max_size=`は、コードがstoreに残す量を制限しません。サンプルが残すのは、語やフレーズと同じくらいの長さのテキストです。
- コードは、指定したイベントごとに、送る前に動きます。差分のイベントを指定すると、テキストが届くたびにRubyが動き、その間、ワーカーはほかの処理をしません。スクリプトをファイルで指定するときは、`cache`を付けます。
- フィルタの中から別のサービスには問い合わせられません。`Nginx::Async`は例外になります。リクエストをupstreamへ送る前なら、ハンドラから問い合わせられます([ハンドラからHTTPのAPIを呼ぶ](http-api.md))。
- フィルタが何をためるか、ヘッダ、キャッシュ、サブリクエストをどう扱うか、`on_error=`がどの場合に働くかは、[英語のディレクティブのリファレンス](../../directives/README.md#the-parameter-change)にあります。メソッドに渡すイベントの形は、[英語のメソッドのリファレンス](../../class_and_method/README.md#nginxfilterevent-class)にあります。
