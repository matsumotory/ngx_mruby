# ブロックせずに待つ

nginxのワーカーは、1つのイベントループで多くの接続を同時に処理します。`sleep`やソケットの読み込みのような、ブロックする呼び出しでハンドラが待つと、ワーカー全体が止まります。`Nginx::Async.sleep`と`Nginx::Async::HTTP.sub_request`を使うと、ハンドラはnginxを通して待ちます。ハンドラのRubyのコードはファイバーの中で動きます。このファイバーはnginxに制御を返し、nginxがイベントループからそのファイバーを再開します。

```diagram
async-sleep
caption: accessハンドラが`Nginx::Async.sleep`を呼んでから、ハンドラのコードが先へ進むまでに起きることを示します。
source: mrbgems/ngx_mruby_mrblib/mrblib/mrb_nginx.rb 100-106
source: src/http/ngx_http_mruby_async.c 415-430 503-591 615-630 659-693
source: src/http/ngx_http_mruby_module.c 942-959 1099-1132
source: src/http/ngx_http_mruby_core.h 30-35
at: 819212d88 2026-11-01
call: accessハンドラの<wbr>コードが、<wbr>ファイバーの<wbr>中で<wbr>`Nginx::Async.sleep(500)`を<wbr>呼ぶ
timer: `__sleep`が<wbr>nginxの<wbr>イベントループに<wbr>500ミリ秒の<wbr>タイマーを<wbr>加え、<wbr>`Fiber.yield`が<wbr>ファイバーを<wbr>中断する
done: ハンドラは<wbr>`NGX_DONE`を<wbr>返す。<wbr>nginxは<wbr>リクエストを<wbr>保ったまま、<wbr>ハンドラを<wbr>離れる
serve: タイマーが<wbr>動いている<wbr>間、<wbr>ワーカーは<wbr>ほかの<wbr>接続を<wbr>処理する
fire: タイマーが<wbr>切れると、<wbr>`ngx_mrb_timer_handler`が<wbr>ファイバーを<wbr>再開できる<wbr>状態に<wbr>して、<wbr>リクエストを<wbr>nginxに<wbr>戻す
resume: nginxが<wbr>ハンドラを<wbr>もう一度<wbr>呼び、<wbr>ハンドラが<wbr>ファイバーを<wbr>再開する。<wbr>コードが<wbr>終わると、<wbr>accessフェーズは<wbr>待たなかった<wbr>ときと<wbr>同じように<wbr>結果を<wbr>扱う
```

- ngx_mrubyは、`ngx_mrb_start_fiber`で、各ハンドラのコードをmrubyのファイバーの中で実行します。`Nginx::Async.sleep`は、nginxのタイマーをセットしてファイバーを中断します。ファイバーが中断している間、ハンドラは既に`NGX_DONE`を返していて、ワーカーはほかの接続を処理します。
- タイマーが切れると、`ngx_mrb_timer_handler`はファイバーを再開できる状態にして、`ngx_http_post_request`でリクエストをnginxに戻します。nginxはハンドラをもう一度呼び、ハンドラはコードを始めずにファイバーを再開します。コードが終わると、ハンドラは待たなかったハンドラと同じように結果をフェーズに返します。結果の無いaccessハンドラの後、nginxは次のaccessハンドラへ進みます。`satisfy any`で403を返すと、nginxは次のaccessハンドラを試します。ファイバーが待っている間、nginxはコードをもう一度実行しません。
- `mruby_set`のハンドラはrewriteモジュールのスクリプトの中で動くので、nginxはこのハンドラをもう一度呼びません。ngx_mrubyがファイバーを再開し、コードが終わると変数に値を入れ、次のハンドラからフェーズを進めます。
- `Nginx::Async::HTTP.sub_request`は、nginxのサブリクエストを始めてファイバーを中断します。サブリクエストが終わると、nginxがリクエストを起こしてハンドラをもう一度呼び、ハンドラがファイバーを再開します。`sub_request`は、そのファイバーにレスポンスを返します。
- `mruby_set`とpost-read、server rewrite、rewrite、access、contentのハンドラは待機して再開できます。中断したハンドラは`NGX_DONE`を返します。
- v2.7.3の修正以降、nginxは`Nginx::Async.sleep`で待つcontentハンドラのリクエストを保持します。v3系もこの修正を含みます。コードの応答や戻り値のステータスでリクエストが完了します。v2.7.2までは、sleepの時点で応答せずにリクエストが終わりました。
- v3.0.0から、`Nginx.redirect`は呼び出したハンドラが終わったときに効くので、リダイレクト先のハンドラも待てます。
- v3.0.0から、contentハンドラは`Nginx::Async.sleep`の後でも`Nginx::Async::HTTP.sub_request`を待てます。v2.7.3は、ここで`RuntimeError`を出します。
- v3.0.0から、`mruby_set`では`Nginx::Async::HTTP.sub_request`が`RuntimeError`を出します。nginxは、rewriteモジュールのスクリプトのサブリクエストを待たないためです。v2系では、nginxは変数を待たずにcontentフェーズへ進みました。
- ヘッダフィルタ、ボディフィルタ、logハンドラでは、両メソッドが`RuntimeError`を起こします。
- `Nginx::Stream::Async.sleep`も、streamのセッションのコード（`mruby_stream`、`mruby_stream_code`）で同じように待ちます。タイマーが切れると、nginxがaccessフェーズのハンドラをもう一度呼び、ハンドラがファイバーを再開します。セッションは、コードの結果に従って先へ進みます。セッションはコードを1回だけ実行します。待つ間に届いたUDPのセッションのデータグラムや、TCPのセッションのクライアントからのバイトで、コードがもう一度始まることはありません。
- コードが待つ間にクライアントが接続を閉じても、コードは先へ進みます。nginxは、ハンドラが動く間はHTTP/1.xのリクエストのクライアントから読まず、コードが待つ間はstreamのセッションのクライアントからも読みません。閉じたことは、レスポンスを書くときか、コードの再開の後に分かります。待つ間にnginxがリクエストかセッションを終えると、ファイバーは再開しません。シャットダウン中のワーカーで`worker_shutdown_timeout`が切れたときがその例で、待ちの後のコードは`ensure`節も含めて動きません。リロードでは、古いワーカーが処理中の待ちを最後まで進めてから終わります。古いワーカーで待っていたUDPのセッションのクライアントには、応答が届きません。ワーカーがlistenするソケットを閉じているためです（[Nginx::Stream::Async#sleep](../../class_and_method/README.md#nginxstreamasyncsleep)）。
- mruby-sleepの`sleep`、mruby-socketのソケット、ファイル、シェルのコマンド、Redisの呼び出しで待つコードは、その間ワーカーをブロックします。詳しくは[信頼境界](../../security/trust-boundary.md)にあります。

## 待つ<wbr>リクエストの<wbr>数を<wbr>制限する

nginxは、`limit_conn`と`limit_req`をpreaccessフェーズで適用します。preaccessフェーズは、rewriteフェーズの後、accessフェーズの前です。そのため、待つリクエストへの効き方は、どのハンドラで待つかで変わります。

| 待つハンドラ | `limit_conn` | `limit_req` |
|---|---|---|
| `mruby_set`、post-read、server rewrite、rewrite | 待つ間のリクエストを数えません | 待った後にリクエストを拒否します |
| access、content | 待つ間のリクエストを数えます | ハンドラが動く前にリクエストを拒否します |

待つリクエストの数をクライアントが決められるときは、accessハンドラかcontentハンドラで待ち、そのlocationに`limit_conn`を設定してください。nginxは、待つリクエストと、それが使う`worker_connections`の1つを、待ちが終わるまで保ちます。クライアントが接続を閉じても同じです。`limit_conn`も、待ちが終わるまでそのリクエストを数えます。rewriteハンドラで待つときに`http2_max_concurrent_streams`と`http3_max_concurrent_streams`が制限するのは、1つの接続のリクエストの数だけです。

リファレンスの[Nginx::Async](../../class_and_method/README.md#nginxasync-class)に、両方のメソッドの説明があります。ngx_mrubyがハンドラのファイバーをどう保ち、再開し、取り消すかは、開発者向けの[ハンドラが待つ仕組み](../DEVELOPMENT.md#ハンドラが待つ仕組み)に書いてあります。

関連する制約の資料：

- [v2.7.3の挙動変更](../../releases/v2.7.3.ja.md)
- [Nginx::Async#sleep](../../class_and_method/README.md#nginxasyncsleepmsec)
