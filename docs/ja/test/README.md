ngx_mrubyのテストはCRubyで動き、リクエストもCRubyから送ります。ngx_mrubyのテストは、まだごく初期の実験的なバージョンです。

プルリクエストを歓迎します。
## テストを追加する
##### ``test/conf/nginx.conf``にlocationの設定を追加する
```nginx
# Nginx.hello test
location /mruby {
    mruby_content_handler build/nginx/html/unified_hello.rb cache;
}
```
##### locationの設定にスクリプトが要るなら、``test/html/``にフックのスクリプトを追加する
```ruby
# test/htdocs/unified_hello.rb
if server_name == "NGINX"
  Server = Nginx
elsif server_name == "Apache"
  Server = Apache
end

Server::rputs "Hello #{Server::module_name}/#{Server::module_version} world!"
```
##### ``test/t/ngx_mruby.rb``にテストのコードを追加する
```ruby
assert('ngx_mruby', 'location /mruby') do
  res = HttpRequest.new.get base + '/mruby'
  assert_equal 'Hello ngx_mruby/0.0.1 world!', res["body"]
end
```

テストのクライアントは`test/t/client.rb`です。`test.sh`は、`test/t/ngx_mruby.rb`と各ケースのファイルをCRubyで実行し、その前に`ruby -r`でクライアントを読み込みます。CRubyは、mrubyのビルドと同じく3.0以降が要ります。クライアントは、`HttpRequest`、`SimpleHttp`、`SimpleTest`を定義します。これらは、テストがこれまでmrubyの`test`のビルドから使っていたmrbgemのmatsumotory/mruby-httprequest、mruby-simplehttp、mruby-simpletestと同じように動きます。

- リクエストは、1つの接続に1つずつ、HTTP/1.0で送ります。`Connection: close`、`Host`、`Accept: */*`を付け、ヘッダの名前は、`Content-type`のように先頭だけを大文字にして並べ替えます。クライアントは、nginxが接続を閉じるまで、タイムアウトなしでレスポンスを読みます。
- レスポンスは`SimpleHttp::SimpleHttpResponse`です。`res["code"]`はステータスのIntegerで、`res["body"]`はボディです。`res["<name>"]`は、小文字のヘッダ名でそのヘッダの値を返します。同じヘッダが2回以上来たときは、値のArrayを返します。
- `SimpleTest`は、mruby-simpletestのアサーション(`assert_true`、`assert_equal`、`assert_include`、`assert_raise`、`assert_float`ほか)を同じメッセージで持ちます。`skip`も持ちますが、gemと同じく、`skip`を呼んだテストはクラッシュとして数えます。
- `t.report`は件数を出力し、失敗またはクラッシュしたテストがあると例外を投げます。そのため、ファイルは0以外で終了し、`test.sh`は止まります。

テストは、バイナリの文字列で動きます。`test.sh`は`-E ASCII-8BIT`を渡し、`test/t/ngx_mruby.rb`と`test/t/cases/_prelude.rb`は、先頭にマジックコメントの`# encoding: ascii-8bit`を持ちます。そのため、`String#size`はバイト数を数え、`File.read`とコマンドの出力はバイト列の文字列になります。UTF-8でないバイトを含むログも、行に分けられます。`JSON.parse`は標準ライブラリのJSONを使い、`usleep`はクライアントが定義します。`build_config.rb`には今もmrubyの`test`のビルドがありますが、テストはこれを使いません。

`HttpRequest`と`SimpleHttp`はTLSを持たず、`https`のURLも、TLSなしのHTTPでそのURLのポート(ポートが無ければ443)へ送ります。HTTPSのリクエストを送るには、既存のテストと同じように、`base_ssl(port)`が返すURLで`curl -k`を実行するか、`openssl s_client -connect localhost:<port>`を実行してください。例は、`test/t/ngx_mruby.rb`のテストにある`` `curl -s -k #{base_ssl(18082) + '/'}` ``です。

## フラグメントとケースのファイルでテストを追加する

`test/conf/nginx.conf`と`test/t/ngx_mruby.rb`を編集する代わりに、テストを専用のファイルに置くこともできます。

- `test/conf/conf.d/<name>.conf`：`http {}`ブロックの最後でインクルードするフラグメントです。フラグメントは、専用のポートの`server {}`を持ちます。ポートは18080から18399で、18199までの番号はすべて使われています。18116は`test/t/cases/_second_instance.rb`が起動する2つ目のnginxが、18180、18181、18185、18288、18289、18302、18369は`test/t/cases/_workers.rb`のnginxが使います。18202から18204は`test/t/cases/_upstream_notify.rb`のnginxが、18205と18206は`test/t/cases/_upstream_earlyresp.rb`のnginxとモックのupstreamが使います。18275は、`test/conf/conf.d/111-async-sub-request-body.conf`のサブリクエストのために`test/t/cases/_sub_request_body.rb`が起動するモックのupstreamが使います。`stream {}`のフラグメントは`test/conf/conf.d/stream/`に置きます。そのポートは12345から12399です。12357と12385から12388は2つ目のnginxが、12379と12393は`_workers.rb`のnginxが使います。12393から12396は、別に順番に動くケースの`_udp_wait_session.rb`と`_udp_wait_reload.rb`、それぞれのupstreamが使います。12345から12399のポートは、どれもどちらかのブランチで使われています。そのため、新しいstreamのフラグメントは、`stream/54-match-state.conf`の18251から18254のように、もう一方の範囲の空いているポートを使います。各ポートは、これらの範囲の5桁の数で書いてください。そう書くと、`TEST_SH_PORT_OFFSET`で、そのポートがずれます。説明は下の「ポート」にあります。`master`のケースはマージで`next`に入るので、新しいケースには、両方のブランチで空いているポートを選んでください。`origin/master`と`origin/next`で、その番号を`git grep`して確かめます。18110より小さいポートも使えます。`listen`は、`listen PORT`でなく、`listen 127.0.0.1:PORT`と書いてください。ポートだけを書くと、nginxはマシンのすべてのアドレスでlistenします。スイートには、リクエストが送るコードを実行するlocationもあります。`test.sh`は、`test/conf/`の`listen`か、`address:`を同じ行に書いた`add_listener`に、ポートだけか、`*`、`0.0.0.0`、`[::]`とポートを書いた行があると止まります。すべてのアドレスが要るケースでは、行の後ろのコメントに理由を書きます(`listen 18390; # every address: REASON`)。ケースのファイルが自分で書き出す設定は調べません。
- `test/t/cases/<name>.rb`：`test/t/ngx_mruby.rb`の後に実行するテストのファイルです。`test.sh`は、このファイルの先頭に`test/t/cases/_prelude.rb`を付けて実行します。`_prelude.rb`は、`base`、`base_ssl`、`http_host`、`html_path`、`nginx_t`、`tcp_client`、`second_instance`、`suite_path`を定義します。`nginx_t`は、生成した設定で`nginx -t`を実行します。`suite_path`は、`test.sh`が実行するスイートのコピーの中で、スイートのファイルのパスを返します。CRubyのヘルパーは、`` `ruby #{suite_path('test/t/cases/_x.rb')}` ``のように実行してください。説明は下の「ポート」にあります。ケースのファイルは`SimpleTest.new`で始まり、`t.report`で終わります。名前が`_`で始まるファイルはヘルパーで、ケースとしては実行しません。`_tcp_client.rb`、`_filter_connection_client.rb`、`_request_body_client.rb`、`_second_instance.rb`は、`_prelude.rb`のヘルパーとケースが`ruby`で実行するCRubyのスクリプトです。`_wait_for_listen.rb`は、test.shがnginxを待つために実行するCRubyのスクリプトです。説明は下の「nginxがlistenするまで待つ」にあります。`_h3_client.py`は、`test/t/client.rb`の`HttpVersions`がHTTP/3でリクエストを送るために実行するPythonのスクリプトです。説明は下の「HTTP/2とHTTP/3」にあります。`_agent_proxy_client.rb`は、`agent_proxy.rb`が自分で実行するCRubyのスクリプトで、CRuby 3.0以降が要ります。このスクリプトは`test/soak/mock_llm.rb`と`test/soak/http_client.rb`を読み込み、リクエストを送る間、LLMのモックのupstreamを12372と12373で動かします。説明は下の「LLMのモックのupstream」にあります。このスクリプトは、`key=value`の行を出力します。
- フックのスクリプトは、これまでどおり`test/html/`に置きます。フラグメントは、そのスクリプトを`build/nginx/html/<name>.rb`として参照します。
- `test/nginx_module/`は、`test.sh`がテスト用のnginxに組み込む、小さなnginxのモジュールです。ディレクティブの`test_status_filter STATUS [always];`(コンテキストは`location`)は、ngx_mrubyのヘッダフィルタの後に動くヘッダフィルタで、ヘッダを送る代わりにステータスを返します。nginxの`image_filter`が415を返すときと同じ動きですが、`image_filter`にはlibgdが要ります(`test/t/cases/body_filter_status.rb`)。ほかのビルドには入りません。

`test.sh`は、スイートのコピーにあるフラグメントに`nginx.conf`と同じ置き換えをして、ビルドしたnginxの`conf/conf.d/`にコピーします。スイートのコピーの説明は、下の「ポート」にあります。そして、ケースのファイルを1つずつ順に実行します。ケースが失敗すると、`test/t/ngx_mruby.rb`のアサーションが失敗したときと同じく、`test.sh`は0以外のステータスで終了します。

`async_sleep_many.rb`は、1つのコンテンツハンドラが1msのsleepを1,000回行うことを検査します。ポート18188の専用サーバーを使い、サーバー単位のハンドラは設定しません。応答のステータスと本文が、HTTP 200と`slept:1000`に一致するかを検査します。

処理後には、`Nginx::Debug.stats`の`timers`と`gc_root_fibers`が処理前の値に戻ることも確かめます。各HTTP交換は`tcp_client`の60秒上限を使い、EOFまで読みます。カウンタが無い場合や取得に失敗した場合も、ケースは失敗します。検査するのは待機中のタイマーと保持されたファイバーで、リクエストのプールの大きさではありません。

`test.sh`は、全スイートのビルドでこの検査を流すため、nginxとngx_mrubyに`NGX_MRUBY_DEBUG_STATS`を定義します。既存のビルドを更新したら、`ONLY_BUILD_NGX_MRUBY=1`を使う前に、`build/nginx-X.Y.Z/objs/Makefile`を削除してから、一度`sh test.sh`を流してフラグを反映してください。動的モジュールでは`build_dynamic/`の同じファイルを削除し、`BUILD_DYNAMIC_MODULE=1 sh test.sh`を実行してください。

nginxを自分で起動するケースは、CIのsanitizerのセルでも動きます。そうしたケースは`nginx_t`か`second_instance`を使います。sanitizerのセルでは、リークしたプロセスがあると、LeakSanitizerがそのプロセスの出力にレポートを書き足し、終了ステータスを変えます。そのため、そうしたケースは、プルリクエストを開く前に、sanitizerのビルドで1回実行してください。手順は下の「2つのsanitizerの下でテストを実行する」にあります。`nginx_t`は、`nginx -t`の実行ではリークの検出を切ります。`nginx -t`は読んだ設定を解放せずに戻るので、検出を切らないと、nginx自身のメモリの確保がすべて報告されるからです。`test/t/ngx_mruby.rb`の最後にあるstreamだけのテストも、自分が起動したnginxを止める`nginx -s quit`で、同じように検出を切ります。そのプロセスは、`main()`が最初に作るプールを解放せずに、nginxの`main()`から戻ります。検出を切らないと、そのレポートはテストのランナーの`stderr.log`に入ります。`second_instance`は、2つ目のnginxの`error.log`か`stderr.log`にある、sanitizerの最初の行を、`sanitizer`として返します。その行があると、ケースは2つ目のnginxの`error.log`を出します。

### UDPの待機と転送のテスト

`test/t/cases/stream_async_sleep_udp_session.rb`は、連続するsleep、バイナリ本文の完全一致、期限内のshutdownを確かめます。

CRubyのヘルパー`_udp_wait_session.rb`は、ポート12393から12396で、nginxと、受け取ったデータを送り返すupstreamを動かします。

`test/t/cases/stream_async_sleep_udp_reload.rb`は、UDPとTCPのセッションが待つ間に設定をリロードし、クライアントとupstreamが受け取る内容、アクセスログ、ワーカーの終了を確かめます。ヘルパーの`_udp_wait_reload.rb`は、同じポートを使います。

ケースは順に実行します。どちらのヘルパーもnginxを停止した後、ポート12393を使う`workers`のケースが始まります。ヘルパーを`suite_path`から起動するので、`TEST_SH_PORT_OFFSET`で動かしたポートも使えます。

## 必須のステータスチェック

`.github/workflows/test.yml`は、`master`、`next`、`v*.x`へのプルリクエスト、これらのブランチと`v*`タグへのpush、「Run workflow」で起動します。ルールセットが必須とするステータスチェックは`ci-ok`です。`ci-ok`は、`needs`にある各ジョブが成功したか、`changes`の判定でスキップされた場合だけ成功します。対象は`changes`、`build`マトリクスの全ジョブ、`perf`、`files`で、`next`では`soak`も含みます。マトリクスを実行する場合はvalgrindのセルの3つのジョブも対象なので、そのエラーは`ci-ok`を失敗させます。[CIのvalgrind](#ciのvalgrind)を参照してください。どちらのブランチでも、`perf`の結果に`FAIL`か`ERROR`の行があると、`ci-ok`は失敗します。「callgrindで性能を比べる」の「CIで実行する」を参照してください。

プルリクエストの実行は、作成、再オープン、headへのpush、readyへの変更で始まります。イベントは`pull_request`の`opened`、`synchronize`、`reopened`、`ready_for_review`です。Draftでは`changes`と`ci-ok`以外は動かず、ジョブ名も`ci-ok (draft)`になります。この実行ではテストしません。GitHubはDraftをマージしません。このジョブは別の名前なので、成功してもheadに`ci-ok`は付きません。そのため、readyにして始まる実行が成功するまで、headは必須チェックを満たしません。他のPR用ワークフローもDraftではスキップします。

readyのheadへpushすると、前のheadの実行をキャンセルして新しく実行します。baseが動くだけでは実行されません。`gh api -X PUT repos/<owner>/<repo>/pulls/<number>/update-branch`でブランチを更新すると、headへマージコミットがpushされて実行が始まります。その実行の結果は、そのときのheadのコミットと、merge refのbaseのコミットに対するものです。PRにはこの2つを記録します。この記録は[AGENTS.md](../../../AGENTS.md)の「Branches and pull requests」が求めています。baseの更新によって再実行が必要になる条件は、「Review and merge」の条件2が定めています。

キャンセルしたDraftの実行は、結果を報告しません。readyにすると、数える対象の実行が始まり、まだ動いているDraftの実行は`cancel-in-progress`でキャンセルされます。キャンセルされた実行の`ci-ok`は動かず、未完了の他のジョブと同様にcancelledになります。cancelledは成功ではありません。[#692](https://github.com/matsumotory/ngx_mruby/pull/692)の[実行41193944190](https://github.com/matsumotory/ngx_mruby/actions/runs/41193944190)がその例です。以前は`always()`で`ci-ok`が動いて失敗し、[#678](https://github.com/matsumotory/ngx_mruby/pull/678)では有効な実行の成功した`ci-ok`の横に、Draftの失敗した`ci-ok (draft)`が残りました。[実行41191594780](https://github.com/matsumotory/ngx_mruby/actions/runs/41191594780)を参照してください。開始前にキャンセルされたジョブの名前には`name`の式がそのまま残り、`gh pr checks`はcancelledを`fail`と表示します。どちらも有効な実行の`ci-ok`ではありません。

それ以外の実行では`ci-ok`に`always()`を使います。必要なジョブが終わる前に、新しいpushか「Cancel workflow」で実行がキャンセルされると、`ci-ok`は動いて失敗します。その実行はコミットを最後までテストしていないからです。新しいpushによる失敗は、置き換えられた古いheadに残ります。GitHubの説明では`cancelled()`はワークフローがキャンセルされたことを示しますが、必要なジョブの`timeout-minutes`超過でも真になるかは明記されていません。真になるなら`!cancelled()`の`ci-ok`はスキップされ、そのスキップが必須チェックを満たしてしまいます。`site.yml`は`next`へのpushとdispatchでだけ動き、ルールセットはそのジョブを要求しません。`site.yml`の`deploy`は、`build`が成功したときだけ動きます。[サイトのCI](#サイトのci)を参照してください。

CIは、クリーンな環境での最後の確認です。変更を初めて試す場所ではありません。AGENTS.mdの「Branches and pull requests」にこの決まりがあります。CIが流す検査は、先に手元で流します。対象は、追加したファイルの検査([リポジトリに置かないファイル](#リポジトリに置かないファイル))、静的なモジュールと動的なモジュールでのテストスイート、2つのsanitizerとvalgrindの下でのテストスイート、callgrindの比較、ソークテスト、`examples/start`の手順、nginx-tests、サイトの検査、zizmor、プルリクエストが公開する文の検査です([公開する文の検査](#公開する文の検査))。`build_config.rb`、`test/gem_heads.sh`、`.github/workflows/gem-heads.yml`のどれかを変えるときは、GitHubから取るgemの先頭のコミットのレポートも対象です([GitHubから取るgemの先頭のコミット](#githubから取るgemの先頭のコミット))。sanitizer、valgrind、callgrindの比較、ソークテストにはLinuxが要ります。macOSでは、このページの各節にあるように、Linuxのコンテナで流します。

CIが受け持つのは、1台のマシンでは用意しきれないものと、理由を書いてCIに残すと決めた検査だけです。1台のマシンでは用意しきれないものは、`build`マトリクスのほかのセル(ソースからビルドしたOpenSSL 3.5.10と、1つのセルの4.1.1を含みます)、x86-64のrunner、クリーンな環境です。CIは、手元で流した検査をこれらへ広げます。CIに残す検査は、いまはCodeQLの1つだけです([CodeQL](#codeql))。公開する文の検査は、手元で流したうえで、CIでもタイトルか本文を編集するたびに流れます。タイトルと本文はGitHubにあってコミットには入らず、手元で流した後にも編集されるからです([公開する文の検査](#公開する文の検査))。

先に手元で流すと、失敗はCIへpushする前に手元で見つかります。runnerの都合で実行が落ちたときも、同じ検査の手元の結果があれば、コードに問題があるかどうかを切り分けられます。#796では、runnerがパッケージのミラーの名前解決に失敗し、3回の試行が`install`のステップで止まりました。

readyにする前に、作者は変更に関係する検査を手元で実行し、PRの「How was this tested」にコマンドと結果を書きます。どのPRでも、`sh test/check_added_files.sh`と`python3 .github/scripts/check_public_text.py`を流します。`test/ci/changes.sh`が`build`を`standard`か`full`と判定したら、CIの標準の4セルと同じく、静的なモジュールと動的なモジュールでのテストスイートと、sanitizerとvalgrindの下でのテストスイートを流します。テストだけを変えるときも同じです。レビュアーは記録を確認します。手元で流せる検査をCIに任せません。

readyのPRは必要なジョブだけを実行し、全体を約15分で終えます。2026年10月31日の#678では、buildのセルに6〜14分、マトリクス全体に15分かかりました。[実行41191594773](https://github.com/matsumotory/ngx_mruby/actions/runs/41191594773)がその記録です。valgrindの下のジョブは、これより長くかかります([CIのvalgrind](#ciのvalgrind))。`perf`も長く、2026年12月には32分47秒かかりました([実行51503678082](https://github.com/matsumotory/ngx_mruby/actions/runs/51503678082))。その後、2つのシナリオが送るリクエストを減らしたので、いまは約25分の見込みです。CIに検査を加える提案では、その検査をローカルで実行できるか、なぜCIでも要るか、実行が何分延びるかを書きます。

### 実行するジョブの選択

`test/ci/changes.sh BASE HEAD`が変更ファイルを分類します。変更の種類で実行を決めるワークフローはすべてこのファイルを読み、方針を一か所に集約します。`sh test/ci/changes_test.sh`で検査できます。出力はキーごとに1行で、分類は`code`、`tests`、`docs`、`site`、`examples`、`workflows`、`dist`、続いて`soak`と`perf`がそれぞれ`true`か`false`になります。最後の`build`は、`build`マトリクスのどのセルを実行するかを表します。`code`か`tests`が真なら`standard`、それ以外は`none`です。renameは`git diff --no-renames`で旧パスと新パスの両方を分類するため、ソースを`docs/`へ移してもビルドします。`test.yml`の`changes`ジョブは、実行の種類もスクリプトに渡します。渡すのは、Draftかどうか、readyのPRのラベル、push、タグ、「Run workflow」とその`valgrind`入力です。下の2つ目のテーブルの実行では、スクリプトは`build`を、全セルを表す`full`か、`none`に決めます。

次の2つのテーブルのジョブのうち、`codeql`以外は、作者が手元で流した検査を、runnerでもう一度流します。[必須のステータスチェック](#必須のステータスチェック)を参照してください。`codeql`はCIでだけ動きます([CodeQL](#codeql))。`gem-heads`(`.github/workflows/gem-heads.yml`)は、`test/ci/changes.sh`ではなく、自分のパスフィルタで動くかを決めます。`build_config.rb`、`test/gem_heads.sh`、このワークフローのどれかを変えるreadyのPRで動きます。そのような変更では、作者が手元で`bash test/gem_heads.sh build_config.rb "" .claude/tmp/gem-heads.tsv`を流します([GitHubから取るgemの先頭のコミット](#githubから取るgemの先頭のコミット))。`images`と`tarball`(`.github/workflows/images.yml`と`tarball.yml`)も、自分のパスフィルタで動くかを決めます。対象は`dist/`と2つのワークフローのファイルで、`tarball`は、ビルドのgemと、それをcloneするmrubyのファイルも対象にします([イメージとソースのtarball](#イメージとソースのtarball))。

| 分類 | パス | readyのPRが実行するワークフロー |
|---|---|---|
| `code` | `src/`、`mrbgems/`、`mruby/`、`dependence/`、`build_config.rb`、`build_config.rb.lock`、`configure`、`configure.in`、`config.in`、`Makefile.in`、`build.sh`、`nginx_version`、他の分類にない全パス | `test.yml`の`build`マトリクスのうち下の表の標準の4セル、`soak`、`perf`。`examples`と`codeql`は、それぞれのパスフィルタに従って動く。`nginx-tests`は作者が手元で流す。ガイド「OpenTelemetryでリクエストを追跡する」のケースも、全セルの実行でだけ動くので、[OpenTelemetry](#opentelemetry)が挙げる変更では作者が手元で流す |
| `tests` | `test/`、`test.sh`、`.github/workflows/test.yml` | `test.yml`の標準の4セル。`soak`が真ならソーク、`perf`が真なら比較。`test.sh`か`test/nginx-tests/`を変えたときは、作者が手元でnginx-testsも流す。ガイド「OpenTelemetryでリクエストを追跡する」のケースは全セルの実行でだけ動くので、[OpenTelemetry](#opentelemetry)が挙げる変更では、作者が手元で流す |
| `docs` | `docs/`、トップレベルにあるMarkdownのファイル、`AUTHORS`、`LEGAL`、`LICENSE`、`MITL` | ジョブなし。手元で検査：[サイトのCI](#サイトのci)（`next`）、[v2系のページの検査](#サイトの2xページ)（`master`） |
| `site` | `.github/workflows/site.yml`と`site/` | ジョブなし。`docs`と同じ |
| `examples` | `examples/` | examples。サイトは`docs`と同じ扱い。`examples/agent-proxy`のうちnginxが動かすファイル(`nginx.conf`、`proxy.rb`、`tables.rb`)は、`agent_reference.rb`とシナリオ`reference_stream_50`が動かすので、`tests`、`soak`、`perf`にも数える。examplesは、自分のパスフィルタで、`examples/agent-proxy`のモックのプロバイダである`test/soak/mock_llm.rb`の変更でも動く |
| `workflows` | `.github/`のうち`test.yml`と`site.yml`を除いたもの | zizmorは全ワークフローを検査。`.github/workflows/`と`.github/codeql/`はCodeQLも対象。`images`と`tarball`は自分のファイルで動く |
| `dist` | `dist/` | パスフィルタで`images`と`tarball`が動き、すべてのイメージのセルとtarballをビルドして検査する。何もpushしない。`test.yml`は何も流さない。作者は先に、手元のマシンで動くセルをビルドする([イメージとソースのtarball](#イメージとソースのtarball)) |

標準の4セルは、静的モジュールと動的モジュール、nginxのmainline 1.31とstable 1.30を、それぞれ少なくとも1回ビルドします。メモリの検査も、2種類とも実行します。

| セル | nginx | モジュール | OpenSSL | nginxの動かし方 |
|---|---|---|---|---|
| nginx 1.31.11、静的モジュール | 1.31.11 | 静的 | `--with-openssl-src` | 直接動かす |
| nginx 1.30.9、動的モジュール | 1.30.9 | 動的 | ビルドしてインストールしたOpenSSL | 直接動かす |
| sanitizerのセル | 1.31.11 | 静的 | ビルドしてインストールしたOpenSSL | AddressSanitizerとUndefinedBehaviorSanitizerを付けてビルドする。[2つのsanitizerの下でテストを実行する](#2つのsanitizerの下でテストを実行する)を参照 |
| valgrindのセル | 1.31.11 | 静的 | ビルドしてインストールしたOpenSSL | valgrindの下で実行する。[CIのvalgrind](#ciのvalgrind)を参照 |

PRでは、この4セルを実行します。valgrindのセルは、`build (..., valgrind, 1/3)`、`2/3`、`3/3`の3つのジョブで実行します。ジョブはそれぞれビルドして、スイートの3分の1を流します(`TEST_SH_PART`、[テストを実行する](#テストを実行する))。どのジョブも60分の上限に近づかず、いちばん遅いジョブで決まるPRの実行が短く保てます。4セルとも、nginxをビルドする前にOpenSSL 3.5.10をビルドしてインストールします。1つ目のセルは、`--with-openssl-src`でOpenSSLをnginxにも組み込み、`configure.in`と`Makefile.in`のこの経路を通ります。

valgrindのセルは、同じnginxとモジュールを、インストール済みのOpenSSLでビルドします。ソースから組み込む経路は通りません。

全セルは、nginx 1.31.11と1.30.9、静的モジュールか動的モジュールか、`--with-openssl-src`を付けるかどうかを組み合わせた8セルに、sanitizerのセルと、NDKをnginxにリンクする動的モジュールのnginx 1.31.11のセル(`NDK_LINKED`、[イメージとソースのtarball](#イメージとソースのtarball)を参照)と、OpenSSL 4.xの最新のリリースである4.1.1をビルドするセルを加えたものです。4.1.1のセルは、静的モジュールのnginx 1.31.11で、3.5.10の代わりに4.1.1をビルドしてインストールし、`--with-openssl-src`でnginxにも組み込みます。このセルは`OPENSSL_SRC_VERSION`を指定し、ほかのセルはワークフローの`env`にある3.5.10を使います。valgrindのセルは8セルの1つです。全セルは引き続き、夜間のvalgrindの実行、タグのpush、`base`入力のない「Run workflow」で実行します。タグの前にも、ベースブランチの先頭で実行します。タグの前のチェックのPRがあるときはそのPRの実行で、このPRにはラベル`full-matrix`を付けます。チェックにPRが要らないときは、ベースブランチで「Run workflow」を実行します。[docs/releases/README.md](../releases/README.md)の「タグの前に」を参照してください。ほかのセルでしか確かめられない変更、たとえばnginx 1.31.11の動的モジュール向けの変更は、そのバージョンでローカルで確かめます。バージョンは`nginx_version`かセルの`NGINX_VERSION`で選び、モジュールは`BUILD_DYNAMIC_MODULE`で選びます。そのPRにラベル`full-matrix`を付けて、全セルを実行することもできます。

`master`では、`test/ci/changes.sh`が`build`を`standard`か`full`にするPRは、`build`マトリクスでいちばん古いnginx(`master`では1.26.3)と静的モジュールのスイートも手元で流します。`master`の標準の4セルにそのバージョンが入っていないためで、nginxはバージョンによって受け付ける設定が違います(1.27.1より前のnginxは、コンテンツハンドラの無いstreamの`server`を受け付けません)。`next`では、`.github/workflows/test.yml`の`full_matrix`の`NGINX_VERSION`でいちばん古いバージョンは1.30.9で、これは動的モジュールの標準のセルのnginxです。そのため、そのようなPRの実行がこのバージョンをビルドするので、手元の実行は加えません。マトリクスのほかのバージョンで手元でスイートを流すとき(ほかのセルでしか確かめられない変更や、[docs/releases/README.md](../releases/README.md)の「セキュリティの修正」の実行)は、CIのセルが`NGINX_VERSION`から書くのと同じように`nginx_version`を書きます。`nginx_version`の変更をコミットしないように、専用のチェックアウト(headの`git archive`)で書き、そこで`ONLY_BUILD_NGX_MRUBY`を付けずに`test.sh`を流します。理由は[テストを実行する](#テストを実行する)にあります。

```console
$ V=1.30.9
$ printf 'NGINX_SRC_MAJOR=%s\nNGINX_SRC_MINOR=%s\nNGINX_SRC_PATCH=%s\nNGINX_SRC_VER=nginx-%s\n' $(echo $V | tr . ' ') $V > nginx_version
$ sh test.sh
```

`soak`は`code`が真か、`test/soak/`または`test/build_release.sh`の変更時に真になります。`perf`は`code`が真か、性能測定に使う`test/perf/`、`test/build_release.sh`、`test/soak/`のシナリオファイルの変更時に真になります。シナリオが使う、これらのディレクトリの外のファイルを変えたときは、両方が真になります。`examples/agent-proxy/`の`nginx.conf`と`proxy.rb`と`tables.rb`、そして`jwt_*`のシナリオの鍵とトークンを作る`test/t/cases/_signature_tokens.rb`です。未分類のファイルは`code`として全検査を実行し、理由を記載したPRで分類を追加するまでそのままです。複数の分類のファイルを変えるPRは、それぞれの分類に必要なジョブを、すべて実行します。

| 実行の種類 | 3つのジョブ`build`、`soak`、`perf` |
|---|---|
| DraftのPR | `files`とともにスキップ。ジョブ名は`ci-ok (draft)` |
| readyのPR | merge refの第1親であるbaseとの差を上の表で分類。`perf`は`build`が`standard`か`full`なら起動し、`perf`が真かラベル`perf`で比較 |
| ラベル`full-matrix`を付けた、readyのPR | ファイルにかかわらず、全セルと`soak`を実行。`perf`はラベルのないPRと同じ |
| `master`、`next`、`v*.x`ブランチへのpush | スキップ |
| `v*`タグのpush | 全セルと`soak`。`perf`はPRのみ |
| `base`入力が無いか`valgrind`入力がある手動実行。夜間の実行はこれにあたる | 全セルと`soak`。`perf`はPRのみ |
| `base`だけの実行 | ラベルのないPRとして`base`との差を分類する。`perf`はPRでだけ実行する |

`changes`ジョブは、実行のイベントからラベルを読みます。readyのPRに付けたラベルは、次の実行から効きます。次の実行は、headへのpushか、PRをDraftに戻してreadyにし直す操作で始まります。戻す操作は`gh pr ready --undo`、readyにする操作は`gh pr ready`です。ジョブを再実行してもイベントは変わらないので、読むラベルも前の実行と同じです。ラベル`full-matrix`はPRを開くときに`gh pr create --draft --label full-matrix`で付け、readyにしたときに全セルの実行が始まるようにします。リポジトリにこのラベルがなければ、`gh label create full-matrix`で作ります。

`test.yml`だけの変更は`tests`なので、標準の4セルは実行しますが、全セル、`soak`、性能比較は実行しません。それらのジョブを変えるPRは、ラベル`full-matrix`を付けるか、ブランチで`gh workflow run test.yml --ref <branch>`を実行して、それらのジョブを動かします。性能比較はラベル`perf`で動かします。手動実行のジョブ名は`ci-ok (manual)`で、PRに補足の検証結果として記録します。「Review and merge」の条件2が求めるPR自身の実行とは別です。

「Run workflow」で`base`入力にブランチかコミットIDを渡すと、スクリプトは、ブランチが`base`とのmerge baseから変えたファイルを分類します。こうすると、ブランチのPRで何が動くかを確かめられます。

```console
$ gh workflow run test.yml --ref claude/topic -f base=next
```

この実行のジョブ名は`ci-ok (dry run)`で、`ci-ok`ではありません。`base`は実行する人が選ぶので、その結果は、ルールセットがコミットに求めるチェックにならないからです。同じように、`valgrind`入力のある実行のジョブ名は`ci-ok (valgrind)`です。この実行は始まった時点のブランチの先頭をビルドするので、キャンセルされると、そのコミットに失敗した`ci-ok`が残るからです。そのほかの「Run workflow」のジョブ名は`ci-ok (manual)`です。この実行はPRのマージコミットでなくブランチのheadを検査します。そのため、headに`ci-ok`として付くと、PR自身の実行が成功する前に、PRの必須チェックを満たしてしまいます。`valgrind-nightly.yml`は、ジョブの名前でなく、実行の結果を読みます。

`master`、`next`、`v2.x`へのpushでは、`changes`、`files`、`ci-ok`だけが動きます。v3系を昇格するまで、`v2.x`に入るのは`master`のコミットだけで、マージのすぐ後に入ります。`master`と`next`は、PRを通してだけ変更を受け付けます。[AGENTS.md](../../../AGENTS.md)の「Review and merge」の条件2により、セッションがPRをマージできるのは、PRの実行がまだそのマージに当てはまる間だけです。baseがその後に進んだときは、PRとbaseの新しいコミットの両方が`code`か`tests`を変えたときだけ、CIを流し直します。ルールセットは`ci-ok`を求めますが、ブランチがbaseに追いついていることは求めません。ブランチの先頭を単独でビルドしてテストするには、`gh workflow run test.yml --ref next`のように「Run workflow」を使います。夜間のvalgrindの実行もこの形の実行で、`master`の`valgrind-nightly.yml`のスケジュールが、`master`と`next`で起動します。説明は[CIのvalgrind](#ciのvalgrind)にあります。ほかのワークフローは、それぞれの条件で動きます。`site`は`next`へのすべてのpushでデプロイします。`codeql`は、`src/`、`mrbgems/`、ワークフロー、CodeQLの設定を変える`master`と`next`へのpushを検査します。説明は[CodeQL](#codeql)にあります。`examples`と`zizmor`はPRと「Run workflow」のときに動き、pushでは動きません。`public-text`は、readyのすべてのPRと、そのタイトルか本文を編集したときに動きます。説明は[公開する文の検査](#公開する文の検査)にあります。`nginx-tests`は「Run workflow」のときにだけ動き、`master`の`nginx-tests-nightly.yml`が毎晩`next`で起動します。説明は[CIで実行するnginx-tests](#ciで実行するnginx-tests)にあります。`mruby-master`は「Run workflow」のときにだけ動きます。説明は[mrubyのmasterでテストする](#mrubyのmasterでテストする)にあります。GitHubは`master`のワークフローのファイルからしかスケジュールを動かさないので、`image-rebuilds`も`master`から、毎日03:47 UTC(日本時間12:47)と「Run workflow」で動きます。`next`にある同じファイルは、スケジュールでは動きません。このワークフローは、最新のv3系のタグと、プレリリースではない最新のv3系のタグのイメージのうち、ベースの公式nginxイメージが変わったものについて、そのタグで`images.yml`を始めます。v2系については何もしません。説明は[docs/releases/README.md](../releases/README.md#イメージの作り直し)の「イメージの作り直し」にあります。`master`の`proposals.yml`のスケジュールは、毎週月曜日に`next`のプロポーザルを報告します。説明は[プロポーザルの点検](#プロポーザルの点検)にあります。

`build`、`soak`、`perf`、`files`がスキップされたとき、`ci-ok`がそれを成功と数えるのは、`changes`が成功し、その実行にそのジョブは要らないと判定した場合だけです。`perf`はプルリクエストでだけ動くので、`build`が`none`の実行と、プルリクエストではない実行が、これに当たります。`perf`が始まっても、比べるファイルが無いとき、つまり`perf`が`false`でラベル`perf`も無いときは、測らずに成功します。`changes`の失敗のような別の理由でスキップされたジョブがあると、`ci-ok`は失敗します。必要なジョブが成功しなかったときも失敗します。変更したファイルに対して不要なジョブをスキップしたPRは、その実行によって「Review and merge」の条件2を満たします。

<a id="files-that-do-not-belong-in-the-repository"></a>

### リポジトリに置かないファイル

`files`ジョブは、`test/check_added_files.sh BASE HEAD TIP`を実行します。このスクリプトは、ファイルの2つの一覧を調べます。

- 変更が加えるファイル：`HEAD`にあって`BASE`に無いパスです。スクリプトは`git diff --no-renames --diff-filter=A`でこの一覧を作るので、名前を変えたファイルや移動したファイルは、新しいパスに加わったものとして数えます。
- 変更のコミットが加えるファイル：`TIP`からfirst parentをたどって`BASE`まで戻る各コミットを、そのコミットのfirst parentと比べます。コミットの範囲は`git log --first-parent BASE..TIP`です。あるコミットが加え、後のコミットが消したファイルは、マージの後も履歴に残るので、これも調べる必要があります。

`test/forbidden_paths.txt`のパターンに一致するパスは、リポジトリに置けません。一致するのは、次のファイルです。

- `.claude/`の下にある、AIのコーディングエージェントが作るセッションのディレクトリと、そのエージェントのローカルの設定。`.claude/`の下で通るのは、`.claude/settings.json`、`.claude/commands/`、`.claude/skills/`だけです。この3つも、別の`.claude/`の下にあると失敗します。
- 最上位に作るビルドのディレクトリの`build/`、`build_dynamic/`、`build_soak/`、`build_perf/`と、`mruby/build/`
- サイトのビルドの`site/dist/`、`site/build-screenshots/`、`site/generated/`、`site/.astro/`
- `./configure`かMakefileが最上位に書くファイル。`Makefile`、`config`、`config.status`、`autom4te.cache/`、`mrbgems_config`、`.mruby_version`と、`.openssl_*_done`のファイル、`.openssl_options`です。
- `.vagrant/`
- GNU Globalかctagsが作るタグのファイル
- `.log`のファイル
- `.env`と`.env.*`
- 秘密鍵の素材
- エディタやOSが残したファイル
- `node_modules/`、`__pycache__/`、`.pyc`のファイル
- コアダンプ

1つ目の一覧のファイルは、パスがパターンに一致すると、終了ステータス1で失敗します。空のとき、つまり0バイトのときにも失敗します。ただし、名前が`.gitkeep`か`.keep`のファイルは、空でも失敗しません。どちらの一覧にも、サブモジュールのエントリー、つまりgitlinkが入ります。gitの設定や`.gitmodules`がサブモジュールを無視すると書いていても、同じく入ります。

2つ目の一覧だけにあるファイルは、後のコミットが消したファイルです。新しいコミットでは、履歴から消せません。どのファイルでも失敗させると、コミットを書き換えるまで、チェックは失敗し続けます。コミットを書き換えてよいのは、外に見せられないものが入ったときだけです([AGENTS.md](../../../AGENTS.md#what-public-records-hold)の「What public records hold」)。そのため、パスがパターンに一致するファイルのうち、次のものだけが失敗します。

- `test/forbidden_paths.txt`で、`+`で始まるパターンに一致するファイル。シークレットか、決まった形の無い情報が入る種類のファイルです。`.env`のファイル、秘密鍵の素材、プロセスのメモリが入るコアダンプ、ホストの名前が入る`config.log`とビルドの`libtool`、ユーザーとホストの名前が入るVimのスワップファイル、`.claude/`と`.vagrant/`の下のファイルが当たります。ディレクトリにあるファイルの名前が、gitが追跡していないものまで入るファイルと、このチェックが読めない形の中身が入るファイルも、同じ扱いです。UTF-16で名前が入る`.DS_Store`、画像の縮小版と名前が入る`Thumbs.db`、GNU Globalとctagsが作るタグのファイル、圧縮したものが多い`node_modules/.cache/`が当たります。鍵、`config.log`、`libtool`、タグのファイルの控え(`~`、`.orig`、`.rej`)も、元のファイルと同じように失敗します。
- 中身にシークレットか手元の絶対パスがあるファイル。スクリプトは、加えたときの中身と、その後に変えた中身をすべて読みます。使うパターンは、[公開する文の検査](#public-text)と同じです(`check_public_text.py --blobs`)。バイナリファイルも読みます。たとえばPythonのバイトコードには、ソースのパスが入っています。圧縮した中身と、UTF-16で書いた中身は読めません。公開する文の検査では、後のコミットが消した行に手元のパスがあっても、出力するだけで失敗しません。そのような行の多くは、文書に書いた例やコマンドで、後で書き直したものだからです。一方、パスがパターンに一致するファイルの中にある手元のパスは、ツールが、自分の動いたマシンのパスを書き込んだものです。
- 後のコミットが消したファイルを全部合わせると、どのクローンにも1 MiBを超える量が加わるとき。このときも失敗します。上限は、スクリプトの`history_limit`です。ベースにもheadにも無い中身をpackにした大きさで数えるので、よく縮むログや、移動しただけのファイルは、ほとんど数に入りません。ファイルごとではなく合計で数えるのは、`next`の履歴が、1つ400 kB未満の画像で数百MBに増えたからです。`master`だけのクローンは約11 MB(2027年1月)で、1 MiBはその10分の1です。

ほかのファイルでは、スクリプトは、ファイルの名前と、加えたコミットを出力し、終了ステータスは0のままです。コミットは、そのまま残してください。

スクリプトは、失敗した各パスを出力します。パスには、一致したパターンとパターンのファイルでのその行、「empty file」、中身で見つけたものの種類のどれかが付きます。見つけた文字列そのものは出力しません。また、そのファイルを加えたコミットも付きます。すべてのファイルが通ると、スクリプトは調べたファイルの数を出力し、0で終了します。次のときは、2で終了します。

- パターンのファイルか`.github/scripts/check_public_text.py`が無いとき
- パターンが正しくないとき
- リビジョンがリポジトリに無いとき
- リポジトリがshallowクローンであるとき
- gitのコマンドが失敗したとき

スクリプトが読むのは、パターンのファイルとgitのリポジトリだけです。ファイルの中身は、Python 3で`check_public_text.py`を動かして読みます。中身の無いクローン(`git clone --filter=blob:none`)では、読むものだけをgitが取得します。スクリプトのテストは、`sh test/check_added_files_test.sh`です。数秒で終わります。スクリプト、パターンのファイル、`check_public_text.py`のどれかを変えたら、流してください。

スクリプトは、コミットをfirst parentだけでたどります。その中のマージコミットは、そのコミットのfirst parentと比べます。そのため、2つ目の親が持ち込むファイルは、リポジトリでのパスで調べ、2つ目の親のコミットは1つずつは調べません。こうすると、`./update-mruby-subtree`によるサブツリーのマージの、squashしたコミットを調べずに済みます。そのコミットのパスには、`mruby/`のプレフィックスがありません。一方で、マージしたサイドブランチのあるコミットが加え、同じサイドブランチの後のコミットが消したファイルは、このチェックからは見えません。

プルリクエストでは、ジョブは、プルリクエストのマージコミットを、`fetch-depth: 0`で履歴ごとチェックアウトします。そして、マージコミットを、そのfirst parentと比べます。first parentは、プルリクエストをマージした先のベースブランチです。また、プルリクエストのheadのコミットから、そのベースまでのコミットを調べます。headのコミットは、マージコミットの2つ目の親です。そのため、ブランチがベースより遅れているプルリクエストでも、その間にベースが消したファイルでは失敗しません。ブランチへのpushでは、ジョブは、ブランチの前の先頭の`github.event.before`を、pushしたコミットと比べます。そして、その間のコミットを調べます。タグのpush、ブランチを作るpush、手動の実行には比べるものが無いので、ジョブは成功します。スクリプトかパターンのファイルを変えるプルリクエストは、そのプルリクエストにあるバージョンのスクリプトとパターンで調べます。そのため、その変更はプルリクエストのレビューの対象になります。

`test/forbidden_paths.txt`は、1行に1つずつ、POSIXの拡張正規表現を持ちます。形式は`grep -E`が読むものと同じです。スクリプトは、各パターンが、リポジトリの最上位からのパスに一致するかを見ます。`+`で始まる行は、後のコミットが消しても失敗するファイルのパターンで、後ろにあるパターンより優先します。`!`で始まる行は例外です。ほかは`.gitignore`と同じく、パスが一致した最後の行が結果を決めます。たとえば`.claude/skills/a/SKILL.md`は、`+(^|/)\.claude/`に一致し、その後で例外の`!(^|/)\.claude/skills/`に一致するので、通ります。一方、`.claude/skills/a/.DS_Store`は、さらに下の`(^|/)\.DS_Store$`にも一致するので、失敗します。空の行と、`#`で始まる行はコメントです。パターンは一般的なものにしてください。ほかのプロジェクト、人、ホストの名前は、入れないでください。

プルリクエストを開く前にこのチェックを実行するには、変更をコミットし、ベースブランチと比べてください。`next`への変更なら、ベースは`origin/next`です。引数が2つでも、スクリプトは`HEAD`からベースまでのコミットも調べます。スクリプトには履歴のすべてが要るので、shallowでないクローンで実行してください。

```console
$ git fetch origin master
$ sh test/check_added_files.sh origin/master HEAD
check_added_files.sh: 2 added file(s) checked between origin/master and HEAD and in the 2 commit(s) of origin/master..HEAD, none forbidden or empty
```

ファイルが失敗したら、そのファイルを変更から外してください。`git rm --cached <path>`で外すと、ファイルはディスクに残ります。そのファイルがリポジトリに要るものなら、同じプルリクエストで`test/forbidden_paths.txt`を変え、プルリクエストの説明に理由を書いてください。空のファイルなら、変えるのはスクリプトです。

後のコミットが消したファイルで失敗したときは、そのファイルを加えたコミットがある間、チェックは失敗し続けます。チェックを通すためにコミットを書き換えないでください。ブランチには、行ったことを、行った順に残します。秘密鍵や`.env`のように、公開してはならないものがファイルに入っていたら、まずそれを無効にします。次に、コミットを書き換えるかどうかを、リポジトリのオーナーに尋ねます。そのとき、中身は引用しないでください。大きさで失敗したときと、公開してはならないものが入っていないときは、ファイルの名前とコミットをプルリクエストに書き、オーナーに尋ねます。[AGENTS.md](../../../AGENTS.md#review-and-merge)の「Review and merge」の条件を満たせないときと、同じ扱いです。

このようなファイルを、コミットに入る前に見つけるには、変更をステージし、インデックスをチェックします。`git write-tree`は、インデックスをツリーとして書き出します。

```console
$ git add -A
$ sh test/check_added_files.sh HEAD "$(git write-tree)"
check_added_files.sh: 1 added file(s) checked between HEAD and c4d0e9f158ace7a6a8a55ac1d0195fb55836d1e5, none forbidden or empty
```

<a id="public-text"></a>

### 公開する文の検査

`.github/workflows/public-text.yml`は、プルリクエストが公開する文を、[AGENTS.md](../../../AGENTS.md#what-public-records-hold)の「What public records hold」に照らして検査します。動くのは、readyのすべてのプルリクエストで、ベースブランチと変えたファイルは問いません。タイトルか本文を編集したときにも、もう一度動きます。Draftでは何も動きません。このワークフローは`test.yml`のジョブではなく、`ci-ok`の`needs`にもありません。しかし、失敗するとheadのチェックが失敗になり、「Review and merge」の条件2は、その状態でのマージを認めません。ジョブは、まずスクリプトの自己テストの`python3 .github/scripts/test_check_public_text.py`を流し、次にプルリクエストのマージコミットで`.github/scripts/check_public_text.py`を実行します。タイトルと本文は、実行のイベントのペイロードから`--event-file`で読みます。ペイロードには、環境変数のような大きさの上限がありません。所要時間は数十秒です。

スクリプトが読むものは3つです。1つ目は、プルリクエストが加える行と、そのコミットのそれぞれが加える行です。マージコミットは、ブランチのすべてのコミットをベースブランチに入れます。そのため、あるコミットが加え、後のコミットが消した行も公開されます。マージのコミットでは、どの親にも無い行を読みます。コンフリクトを解決したときに書いた行が、これに当たります。`git log --cc`が表示する行です。vendoringした`mruby/`と`dependence/`、生成した`configure`、バイナリファイルは除きます。`git subtree`がvendoringのために書いたコミットの行も読みません。1つ目からは、シークレット、手元の絶対パス、メールアドレス、だれが決めたかを書いた文を探します。シークレットは、キー、トークン、秘密鍵の形で探します。2つ目はコミットのメッセージで、マージのコミットも読みます。`origin/master`、`origin/next`、`origin/v2.x`にすでにあるコミットは、行もメッセージも読みません。この検査は、文を公開の前に止めるためのものだからです。3つ目はタイトルと本文です。2つ目と3つ目からは、同じものに加えて、次の4種類も探します。ホームディレクトリの下のパス、開発者のマシンの説明、作業者の間での作業の分担、課金の話です。追跡しているファイルからは、この4種類を探しません。コントリビューター向けの文書では、OSごとの検査の流し方を説明してよいからです。`noreply`を含むアドレス、`SECURITY.md`の連絡先、RFC 2606とRFC 6761が予約したドメインのアドレス、URLのユーザー情報、gitのリモートのユーザー、Dependabotの署名の行も報告しません。予約したドメインは`example.com`、`.invalid`、`.test`などで、gitのリモートのユーザーは`user@host:path`と`ssh://user@host/path`の形です。Dependabotの署名の行は、Dependabotが自分のコミットの末尾に付ける、GitHubのサポートのアドレスを書いた`Signed-off-by: dependabot[bot] <...>`の行で、その行だけで1行になっているときに限ります。加える行は、`core.quotePath=false`を付けた`git diff`と`git log`の出力から読みます。`.gitattributes`の属性は使いません。テキストファイルの行を隠すことがあるからです。クローンの`.git/info/attributes`は、いまも行を隠せます。`+++ `で始まる行をファイルの名前として読むのは、`diff --git`の行と、そのファイルの最初のhunkの間だけです。マージでは、`diff --git`の代わりに`diff --cc`の行が出ます。見つけたものごとに、ファイルか文、行、種類、書き直し方を出力し、一致した文字列そのものは出力しません。そのうえで、終了コード1で終わります。見つけたものを無効にする目印や設定はありません。コミットだけが持つものを除いて、新しいコミットで行を書き直します。

前のコミットだけが加える行と、コミットのメッセージの行は、新しいコミットでは消せないので、そのコミットと一緒に出力します。そこにシークレットがあると、検査は失敗します。新しいコミットを重ねても、シークレットは安全にならないからです。まずシークレットを無効にし、次に、そのコミットをどうするかをリポジトリのオーナーに尋ねます。値は引用しないでください。ほかの種類の行では、検査は失敗しません。失敗させると、ブランチの書き換えを求めることになるからです。コミットがpush済みなら、行を引用せずに、そのコミットをプルリクエストに書きます。まだpushしていないコミットは、どちらの場合もpushしないでください。どう扱うかは、AGENTS.mdの「What public records hold」にあります。コミットを書き換えるのは、オーナーの許可があるときだけです。検査は、まだ何も公開していない、最初のpushの前に流してください。

作者は、プルリクエストをreadyにする前に、コミットしてからこのスクリプトを流します。本文はファイルに書いて渡し、タイトルも渡すときは`--title-file`を使います。次の例の`BODY`は、本文のファイルのパスです。

```console
$ git fetch origin next
$ python3 .github/scripts/check_public_text.py origin/next HEAD --body-file "$BODY"
```

何も見つからなければ、何も出力せずに終了コード0で終わります。`--all`は、追跡しているすべてのファイルを、プルリクエストが加える行に使うパターンで読みます。決まりが認める文にパターンが一致しないかを確かめるのに使います。`--blobs`は、`test/check_added_files.sh`のために、ファイルの中身を読みます。スクリプトとそのテストは、Python 3の標準ライブラリだけを使います。

ジョブの名前は`check`です。GitHubはワークフローの実行ごとにcheck runを残し、`gh pr checks`は同じ名前のcheck runのうち最も新しいものだけを表示します。「Ready for review」の直前にタイトルか本文を編集すると、その編集はDraftのときのイベントとして届くことがあります。そのイベントの実行はジョブをスキップし、「Ready for review」で始まった実行より後に始まることがあります。そのときの`gh pr checks`は、検査が成功していても、`check`をスキップとして表示します。「Review and merge」の条件2が数えるのは、headを検査した実行です。headのコミットの実行は、次のコマンドで一覧にします。`--commit`が一致するのは40文字の完全なSHAだけで、PRの本文が書くheadのような短いSHAを渡すと、空の一覧の`[]`だけが出力されます。そのため、`HEAD_SHA`には、`gh pr view`が出力するheadの完全なSHAを入れます。

```console
$ HEAD_SHA=$(gh pr view <number> --json headRefOid --jq .headRefOid)
$ gh run list --workflow public-text.yml --commit "$HEAD_SHA" --json databaseId,event,conclusion,createdAt
```

`conclusion`が`success`の実行は、headを検査して成功した実行です。スキップした実行は、何も検査していません。readyのプルリクエストのタイトルか本文を編集すると、スキップしない実行が始まり、その実行が最も新しい`check`になります。

<a id="サイトの2xページ"></a>

## サイトのv2系のページ

ngx.mruby.orgは`next`の`site/`でビルドします。`/v2/`のv2系のページは`master`の`docs/`から作ります。`master`へのPRでは、v2系のページの検査をCIで流しません。

ドキュメントやリンク先を変えるPRでは、readyにする前に手元で検査します。PRの「How was this tested」にコマンドと結果を書いてください。

1. gitが追跡するMarkdownの相対リンクとアンカーを確かめます。`master`に無い`check_links.py`を`next`から取り出して使います。`T`は、リポジトリ外に用意した作業用ディレクトリです。

   ```console
   $ git fetch origin next
   $ git show origin/next:site/scripts/check_links.py > "$T/check_links.py"
   $ git ls-files -z -- '*.md' ':!:mruby/' ':!:dependence/' | xargs -0 python3 "$T/check_links.py" .
   ```

2. `next`のチェックアウトで、`site/`に移動して`npm ci --ignore-scripts`と`npx playwright install chromium webkit`を実行します。続けて`NGX_MRUBY_V2_TREE=DIR npm run check:ci`を流します。

   `DIR`は、検査するPRをチェックアウトしたディレクトリです。

このコマンドは、`next`のv3系のページとPRのv2系のページをビルドし、ブラウザの検査も含めて確かめます。表示された`next`のコミットと、PRのheadを結果に添えてください。Rubyのブロックは、`MRBC`で指定したコンパイラか、同梱mrubyの`mruby/build/host/bin/mrbc`でコンパイルします。どちらも無ければ、その検査を省略したことを最後に表示します。

検査は、解決できないリンクやアンカー、gitが追跡しないファイルへのリンク、v2系のバナーの欠落を検出します。検索結果に別のバージョンのページが混じった場合も失敗します。

`docs/releases/`のリリースノート(`vX.Y.Z.md`と`vX.Y.Z.ja.md`)は、`master`を`next`へマージすると、v3系のページ(`/releases/...`と`/ja/releases/...`)にもなります。この検査はv3系のページを`next`のチェックアウトの`docs/`からビルドするので、PRが加えるか変えるリリースノートを、v3系のページとしては検査しません。`next`の日本語のページの検査(和文と英数字の間のスペース、コードブロック、行の折り返し)も、そのファイルを読みません。そのため、リリースノートを加えるか変えるPRは、流す前にそのファイルを`next`のチェックアウトの`docs/releases/`にコピーし、pushしないローカルのコミットにします。

```console
$ git add docs/releases/vX.Y.Z.md docs/releases/vX.Y.Z.ja.md
$ git commit -m 'Release notes to check (local only, not pushed)'
```

ジェネレーターはgitが追跡するファイルだけを読みます。また、`site/scripts/export-docs.mjs`は、ソースがコミット`HEAD`に無いページで、`source must exist at HEAD before export`と出して止まります。そのため、ステージするだけでは、新しいファイルでビルドが止まります。`HEAD`にすでにあるファイルの変更なら通りますが、コミットにすれば、どちらの場合も通ります。こうすると、1回の実行で、そのファイルをv2系のページとしてもv3系のページとしても検査します。`check:ci`はローカルのコミットを表示するので、その親である`next`のコミットと一緒に結果に書きます。終わったら、そのチェックアウトを消すか、`origin/next`に戻します。こうすると、`master`をマージした後の`next`へのpushで、これらの検査のためにサイトのデプロイが止まることがありません。

公開に関わるワークフローは、次の2つです。

- `.github/workflows/site-dispatch.yml`は`master`へのpushごとに、`next`の`site.yml`を起動します。新しい`master`からv2系のページをビルドして検査し、成功したときだけ公開します。

  dispatchが拒否された場合や、起動した実行を特定できない場合は失敗します。
- `.github/workflows/site-v2.yml`は「Run workflow」でだけ動きます。`gh workflow run site-v2.yml --ref <branch>`で対象ブランチを選び、`next`のサイトと対象ブランチのv2系のページを組み合わせて検査します。成果物は`site-v2`です。

公開時の`site.yml`が検査するMarkdownは`next`のファイルです。サイトに載らない`master`のファイルは、作者が上のリンク検査で確かめます。どちらのワークフローも`ci-ok`の`needs`には含まれません。

## サプライチェーンの検査

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16057/badge)](https://www.bestpractices.dev/projects/16057)

上はプロジェクトのOpenSSF Best Practicesのpassingバッジです。以下のScorecardとは別の評価です。

4つのワークフローがビルドのサプライチェーンとコードを検査します。どれも`ci-ok`の`needs`にはなく、ルールセットを通じてマージを止めるものではありません。ただし、AGENTS.mdの「Review and merge」は、headのすべてのCIのチェックが成功することを求めます。そのPRで動いた`zizmor`と`codeql`も、このチェックに含まれます。PRで動くワークフローはDraftではスキップし、readyにすると始まります。

### ワークフローの静的解析

`.github/workflows/zizmor.yml`は、[zizmor](https://docs.zizmor.sh/)を実行します。動くのは、`.github/workflows/`、`.github/dependabot.yml`、`.github/zizmor.yml`を変えるreadyのプルリクエストと、「Run workflow」です。pushでは動きません。PRの実行で同じファイルを検査済みだからです。zizmorは、`.github/`の下のファイルを、デフォルトのpersonaで監査します。この監査には、GitHubに問い合わせる監査も入ります。たとえば、既知の脆弱性があるアクションや、アクションのリポジトリに無いコミットを調べる監査です。指摘が1つでもあると、ジョブは失敗します。同梱した`mruby/`のツリーには、mruby自身のワークフローがあり、ngx_mrubyはそれらを実行しません。それらのワークフローは監査しません。zizmorのバージョンは、ワークフローの`version:`で固定しています。Dependabotは、アクションの固定は更新しますが、この入力は更新しません。2026-12-26からは、リポジトリの設定でも、アクションの`uses:`のすべてに、完全なコミットのSHAでの固定を必須にしています。ワークフローが使うアクションの中の`uses:`も対象で、タグやブランチの名前で書いたアクションがあると、GitHubはその実行を失敗させます。

指摘は、ワークフローを直すか、理由を添えて受け入れます。受け入れるには、指摘のある行に`# zizmor: ignore[<audit>]`のコメントを付け、その上のコメントに理由を書きます。または、`.github/zizmor.yml`に`ignore`のルールを書き、その隣に理由を書きます。プルリクエストを開く前に同じチェックを実行するには、次のようにします。オンラインの監査には、GitHubのトークンが要ります。

```console
$ python3 -m venv .claude/tmp/zizmor && .claude/tmp/zizmor/bin/pip install zizmor==1.31.1
$ GH_TOKEN=$(gh auth token) .claude/tmp/zizmor/bin/zizmor --config .github/zizmor.yml .github
```

### OpenSSF Scorecard

`.github/workflows/scorecard.yml`は、[OpenSSF Scorecard](https://github.com/ossf/scorecard-action)を実行します。動くのは、`master`へのpush、毎週の定期の実行、「Run workflow」です。Scorecardはデフォルトブランチにしか対応しないので、プルリクエストでは動きません。このワークフローは、結果を、Scorecard APIの<https://api.scorecard.dev/projects/github.com/matsumotory/ngx_mruby>に公開し、code scanningにアップロードします。code scanningの結果は、リポジトリのSecurityのタブにあります。また、このワークフローは、SARIFのファイルを、実行のアーティファクトとして5日間保存します。結果を公開すると、Scorecard APIがワークフロー自身を調べます。そのため、このワークフローにはrunのステップも`defaults`もありません。制限の一覧は、ワークフローのファイルの先頭のコメントにあります。

GitHubは、公開リポジトリで60日間活動が無いと、そのリポジトリで定期に動くワークフローを無効にします。そうなると、このワークフローも次の節のワークフローも定期には動かず、何も失敗しません。「Run workflow」で実行するか、ワークフローを有効に戻すと、再び動きます。有効に戻すコマンドは、`gh workflow enable scorecard.yml`と`gh workflow enable gem-heads.yml`です。

### CodeQL

`.github/workflows/codeql.yml`は[CodeQL](https://codeql.github.com/)で`c-cpp`、`ruby`、`actions`の3言語を解析し、結果をリポジトリのSecurityタブのcode scanningへ送ります。`src/`、`mrbgems/`、`.github/workflows/`、`.github/codeql/`を変更する`master`と`next`向けのreadyのPRと両ブランチへのpush、毎週水曜日04:37 UTC、「Run workflow」で実行します。GitHubの定期実行は`master`のファイルから動くため、週次の対象は`master`です。

これは全PRと全pushで動いていたGitHubのdefault setupを置き換えます。default setupはオーナーが管理するリポジトリ設定で無効にしています。ワークフローのファイルは`master`と`next`で共通です。

3言語とも`build-mode: none`です。CとC++はnginxやmrubyをビルドせずソースを解析するため、ビルドは不要です。CodeQLの[Build options for compiled languages](https://docs.github.com/en/code-security/reference/code-scanning/codeql/build-options-for-compiled-languages)では、ビルドなしで作ったデータベースはビルドから作るものより精度が低い可能性があると説明しています。このワークフローも、ほかのワークフローと同じく、アクションをコミットIDで固定し、zizmorの検査を受けます。

vendoringした`mruby/`と`dependence/`は解析しません。前者にはmruby自身がvendoringしたコードも含み、後者はngx_devel_kitです。`init`が`config-file`として読む`.github/codeql/codeql-config.yml`の`paths-ignore`に指定しています。これらはgit subtreeで取り込むupstreamのコードで、手で編集しません。そのため、警告をこのリポジトリでは直さず、upstreamの変更は次のsubtreeの更新で取り込みます。[AGENTS.md](../../../AGENTS.md)の「Do not」を参照してください。

CodeQLはこれらを解析から外します。code scanningにあったこれらの警告は、vendoringしたupstreamのコードとしてdismissしています。このリポジトリからupstreamへは、これらについて何も報告しません。GitHubの[Workflow configuration options for code scanning](https://docs.github.com/en/code-security/reference/code-scanning/workflow-configuration-options)では、`paths-ignore`がRubyなどのインタープリタ言語と、ビルドなしで解析するCとC++に適用されると説明しています。

CodeQLは、[AGENTS.md](../../../AGENTS.md)の「Branches and pull requests」がCIに残すと決めた、ただ1つの検査です。作者は、PRをreadyにする前にCodeQLを流しません。このジョブは結果をcode scanningへ送り、GitHubは、PRが変えた行に出た新しい警告を、PRの中に注釈として表示します([Triaging code scanning alerts in pull requests](https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts/triaging-code-scanning-alerts-in-pull-requests))。手元で流すには、CodeQLのbundleが要ります。固定したアクションが既定で使う版(2.27.3)では、Linuxのarm64向けが約550MBです。CodeQLの[System requirements](https://codeql.github.com/docs/codeql-overview/system-requirements/)では、Linuxのarm64とApple Siliconへの対応はbetaです。このリポジトリでは、CodeQLを手元で流したことはありません。

<a id="githubから取るgemの先頭のコミット"></a>

### GitHubのgemの先頭コミット

`.github/workflows/gem-heads.yml`は、`test/gem_heads.sh`を実行します。動くのは、毎週月曜日、「Run workflow」、`build_config.rb`かスクリプトかワークフローを変えるreadyのプルリクエストです。スクリプトは、ビルドがクローンするGitHubのリポジトリごとに、次のことを報告します。

- ビルドがクローンするブランチの先頭のコミット
- リポジトリのデフォルトブランチが、別のブランチかどうか
- リポジトリの名前が変わったか、リポジトリがアーカイブされたか
- 前のレポートから、先頭が動いたかどうか

調べるリポジトリは、次のとおりです。

- `build_config.rb`の`conf.gem github:`の各行のgem。ブランチは、その行の`branch:`です。行に`branch:`が無ければ、mrubyのデフォルトの`master`です。
- これらのgemと`mrbgems/`のgemが依存するgem。`mruby-redis`が依存する`mruby-pointer`などです。リポジトリの書いていない依存を引く`mruby/mgem-list`も調べます。
- gemが、コミットを指定せずにクローンするライブラリ。hiredisは、`mruby-redis`がコミットを確かめるので、調べません。

スクリプトは、各`mrbgem.rake`を文字として読むだけで、実行しません。

前のレポートは、このワークフローを`master`で実行して成功した、定期の実行か手動の実行のうち、いちばん新しい実行が残したアーティファクト`gem-heads`です。アーティファクトは90日間残ります。`master`は`build_config.rb.lock`をコミットしないので、以前のビルドがどの先頭のコミットを取ったかを記録するのは、このレポートだけです。前のレポートが無い実行は、すべてのgemを`new`と報告します。先頭が動いたgemは、警告のアノテーションと、ジョブのサマリーにあるテーブルのエントリーになり、2つのコミットを比べるリンクが付きます。それでも、ジョブは成功します。リポジトリかブランチを読めないgemがあると、ジョブは失敗します。以前の実行を一覧にできないときも、ジョブは失敗します。前のレポートを取得できないときは、警告になり、すべてのgemを`new`と報告します。

チェックアウトでスクリプトを実行するには、次のようにします。スクリプトには、トークンを持つ`gh`のコマンドが要ります。

```console
$ bash test/gem_heads.sh build_config.rb "" .claude/tmp/gem-heads.tsv
```

実行が先頭の移動を報告したら、セッションは次のようにします。

- 比較のリンクの先にあるコミットを読みます。CIを含む`master`のすべてのビルドと、リリースしたv2系のタグからのすべてのソースのビルドは、既に新しい先頭を取ります。移動だけではCIは動かないので、`master`で`test`ワークフローを実行し、その結果を読みます。コマンドは、`gh workflow run test.yml --ref master`です。
- 新しい先頭でビルドかテストスイートが壊れるときや、v2系の設定、スクリプト、ビルドから見える挙動が変わるときは、その実行を添えてオーナーに報告します。そして、`master`へのプルリクエストを提案します。プルリクエストの中身は、修正か、gemを最後の正常なコミットに固定する`checksum_hash:`で、リリースノートのエントリーも入れます。エントリーの書き方は`docs/releases/README.md`にあります。オーナーのgemの`matsumotory/mruby-*`には、`AGENTS.md`の「Other repositories」が当てはまります。
- `next`では`build_config.rb.lock`が各gemを固定するので、移動が`next`に届くのは、固定を動かすプルリクエストを通したときだけです。`perf`ジョブは、ロックのほかの変更と同じく、そのプルリクエストを測ります。

## プロポーザルの点検

`.github/workflows/proposals.yml`は、`next`の`docs/proposals/`に対して`.github/scripts/check_proposals.py`を実行し、レポートをジョブのサマリーに書きます。動くのは、毎週月曜日の00:53 UTCと、「Run workflow」のときです。点検する決まりは、`AGENTS.md`の「Proposals」にあります。GitHubは`master`のワークフローのファイルからしかスケジュールを動かさず、「Run workflow」も`master`にファイルが無いと使えません。ジョブは、どのブランチから動いても`next`をチェックアウトします。そのため、スケジュールは`master`にあるファイルが動かし、`next`にあるファイルは「Run workflow」のときに動きます(`gh workflow run proposals.yml --ref next`)。ジョブは2つのファイルで同じで、ジョブを変えるときは両方を変えます。プルリクエストでは動かず、`ci-ok`の`needs`にもありません。

スクリプトは、`docs/proposals/`の直下にある各ファイルを、進行中のプロポーザルとして読みます。`archive/`は読みません。各ファイルの最初の`##`の見出しより前から、`Status:`で始まる段落と、`Next step:`か`Waits for:`で始まる段落を読み、後者の中でいちばん新しい日付(`YYYY-MM-DD`)を取ります。gitからは、そのファイルを変えた最後のコミットの日付を、レポートの日と同じUTCで取ります(`TZ=UTC0 git log -1 --date=format-local:%Y-%m-%d --format=%cd`)。そのため、ジョブは履歴をすべてチェックアウトします。コードフェンスの中の行は読みません。フェンスの中の`Next step:`で始まる行は次の作業にならず、フェンスの中の`##`で始まる行は見出しになりません。レポートには、これらの値を並べたプロポーザルのテーブルと、判断が要るプロポーザルの一覧が入ります。一覧の各項目には、次の理由が付きます。

- プロポーザルが書いた日付を過ぎた(実行した日のUTCの日付より前)
- 14日を超えて、そのファイルを変えたコミットが無い
- 次の作業も、待っているものも書いていない

レポートの後のステップは、一覧の各プロポーザルについて、warningの注釈を1つずつ書きます。サマリーを開かなくても、実行のページと`gh run view <id>`に表示されます。成功した実行は通知を送らないので、レポートは作業の開始時に、`AGENTS.md`の「Proposals」の手順で読みます。`master`の最新の実行を読みます。その実行を読めないときと、最近の実行が無いときは、`next`のチェックアウトでスクリプトを実行します。

スクリプトは、レポートの中身にかかわらず0で終わります。ジョブが失敗するのは、スクリプトかそのテストを実行できないとき(使い方の誤り、ファイルや履歴を読めないとき)だけです。チェックアウトでスクリプトとテストを実行するには、次のようにします。

```console
$ python3 .github/scripts/test_check_proposals.py
$ python3 .github/scripts/check_proposals.py
```

`--today YYYY-MM-DD`はレポートの日を、`--days N`はコミットの無い日数を変えます。特定の日の点検を確かめるときに使います。

## テストを実行する
##### ``./build/nginx``にnginxをビルドし、``./build/nginx``でテストする
```sh
sh test.sh
```

`test.sh`は、`--with-debug`、`--with-http_stub_status_module`、`--with-http_ssl_module`、`--with-http_auth_request_module`、`--with-http_realip_module`、`--with-http_v2_module`、`--with-http_v3_module`、`--with-http_slice_module`、`--with-http_dav_module`、`--with-http_addition_module`、`--with-http_sub_module`、`--with-http_gunzip_module`、`--with-stream`、`--with-stream_ssl_preread_module`と、`test/nginx_module/`のモジュールを付けて、nginxをconfigureします。これらのオプションは、`test.sh`の`NGINX_DEFAULT_OPT`と`NGINX_CONFIG_OPT`にあります。http3のモジュールに要るOpenSSLは、[HTTP/2とHTTP/3](#http2とhttp3)にあります。そのため、テストの設定は、これらのモジュールのディレクティブを使えます。CIは、新しいチェックアウトで同じ`test.sh`を実行します。手元のビルドのディレクトリは、nginxを最初にconfigureしたときのオプションを保ちます。Makefileがnginxを再びconfigureするのは、`build/nginx-X.Y.Z/objs/Makefile`が無いときだけだからです。`BUILD_DYNAMIC_MODULE`のビルドでは、このファイルは`build_dynamic/...`にあります。これらのオプションを変えたら、そのファイルを消し、`ONLY_BUILD_NGX_MRUBY`を付けずに`test.sh`を1回実行してください。そうしないと、nginxは、テストの設定で「unknown directive」のエラーを出して止まります。`nginx_version`、`BUILD_DYNAMIC_MODULE`、`NDK_LINKED`のどれかを変えた後も、`ONLY_BUILD_NGX_MRUBY`を付けずに`test.sh`を1回実行してください。そのとき`test.sh`は、新しいバージョンの`build/nginx-X.Y.Z`か`build_dynamic/`という、別のビルドのディレクトリを使います。そのディレクトリにそのファイルが無ければ、そこでnginxをconfigureします。

`ONLY_BUILD_NGX_MRUBY`のビルドは、mrubyのビルドがシンボルの番号を付け直したときに、ngx_mrubyのソースをコンパイルし直します。番号が付け直されるのは、たとえば`mrbgems/`の`mrblib/`でシンボルが増えたり減ったりしたときです。`config.in`が、オブジェクトを`mruby/presym/id.h`に依存させ、mrubyは、シンボルが変わったときだけこのファイルを書き直します。ほかのヘッダには依存していないので、ヘッダを編集したら、それをincludeする`.c`ファイルを`touch`してください。`config.in`がこの依存を足す前にnginxをconfigureしたビルドのディレクトリでは、`objs/Makefile`にこの依存がありません。上と同じようにそのファイルを消し、`ONLY_BUILD_NGX_MRUBY`を付けずに`test.sh`を1回実行してください。

ngx_mrubyのオブジェクトは、`mruby/include/`のヘッダにも依存していません。別の`struct mrb_state`でコンパイルしたオブジェクトが残っていると、nginxは起動時にsegmentation faultで終わります。`mruby/`を変えた最後のコミットが前のビルドのときと違えば、Makefileは`mruby/build`を消します。すると、mrubyが`mruby/presym/id.h`を書き直し、オブジェクトはコンパイルし直されます。Makefileがこれを行うのは、`.git`がディレクトリのcheckoutだけです。`.git`がファイルになるgit worktreeと、`.git`の無いソースツリーでは、ビルドの前に`rm -rf mruby/build`を実行してください。これらのヘッダを編集して、まだコミットしていないときも同じです。

テストは、最初に失敗したテストのファイル(`test/t/ngx_mruby.rb`、次に`test/t/cases/`の各ケース)で止まります。`TEST_SH_KEEP_GOING=1`を付けると、その後ろのファイルも実行します。`test.sh`は、失敗したファイルごとに`ngx_mruby testing failed:`の行を出力し、最後にそれらをまとめて出して、1で終了します。

valgrindの下でnginxを動かすには、環境変数`NGINX_RUNNER`に値を設定します。

```console
$ NGINX_RUNNER=valgrind sh test.sh
```

valgrindは、`test.sh`の最後にnginxが終了するときに、レポートを書きます。`test.sh`は、valgrindのエラーを自分の終了ステータスに含めません。`test.sh`が出力するのは、nginxの終了ステータスです。下のコマンドのように`--error-exitcode=99`を付けると、valgrindがエラーを数えたときの終了ステータスは99になります。CIと同じように実行を確かめるには、valgrindにCIのオプションを渡し、ログの`ERROR SUMMARY`の行を読んでください。詳しい説明は[CIのvalgrind](#ciのvalgrind)にあります。

```console
$ rm -rf build/valgrind && mkdir -p build/valgrind
$ NGINX_HEATTIME=180 NGINX_RUNNER="valgrind --error-exitcode=99 --keep-debuginfo=yes --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect --suppressions=$PWD/test/valgrind.supp --log-file=$PWD/build/valgrind/valgrind.%p.log" sh test.sh
$ grep 'ERROR SUMMARY' build/valgrind/valgrind.*.log
```

`test.sh`は、実行時のシンボルの上限を8192にしてmrubyをビルドします。`NGX_MRUBY_SYMBOL_MAX`が`build_config.rb`の`MRB_SYMBOL_MAX`を決めます。ほかのビルドは65536のままで、`test/nginx-tests/run.sh`、ソーク、性能の比較もそうです。上限まで作るのは`test/t/cases/core_ext.rb`です。既定の65536では、8倍のシンボルが要ります。自分で値を指定すると、その値を使います。上限に届かない値では、このケースが失敗します。この値だけを変えても、ビルド済みのmrubyは作り直されないので、先に`mruby/build`を消してください。消さない場合も、上限に届かないまま通ることはなく、ケースが失敗します。

`TEST_SH_PART=K/N`は、スイートの一部を実行します。`1 <= K <= N`です。1番目は`test/t/ngx_mruby.rb`を実行し、K番目は、ケースのファイルをN組に分けたK番目の組を実行します。N個を合わせると、この変数の無い`test.sh`と同じものを実行し、どのケースもちょうど1つの組に入ります。CIは、valgrindの下のセルで使います([CIのvalgrind](#ciのvalgrind))。

```console
$ TEST_SH_PART=1/3 sh test.sh
$ TEST_SH_PART=2/3 sh test.sh
$ TEST_SH_PART=3/3 sh test.sh
```

`test/t/cases/_part.rb`は、ケースの重さ(valgrindの下でかかる秒数)で組を分け、組の時間がほぼ同じになるようにします。表には10秒以上かかるケースを書き、ほかのケースは5秒として数えます。新しいケースは、数秒で終わるなら行を足す必要はありませんが、何分もかかるなら足してください。`mcp_checks.rb`は行が無かったので、11〜21分かかるのに5秒と数えられていました。CIの組の時間の差が大きくなったら、重さを直してください。ジョブのログには、各ケースが始まった時刻が`ngx_mruby testing case: ...`の行に出ます。ケースの時間は、同じnginxで先に何を流したかでも変わります。`mcp_checks.rb`は、同じコードで、2組に分けた2番目では650秒、1番目では1249秒かかりました。そのため、表には2回の実行の長いほうを書いています。次の段落の2つのケースは、減らした後に残る割合を掛けた時間です。

`sh test/ci/part_test.sh`は、どのケースもちょうど1つの組に入ること、`K/N`でない値で止まること、`test.yml`がvalgrindのセルのすべての組を流すこと、その組のいちばん長いものが、重さで平均の1.3倍までに収まることを確かめます。CIのジョブはこれを流しません。ケースのファイル名、表、`test.yml`の組のどれかを変えたら流してください。

`event_change.rb`と`mcp_checks.rb`は、`NGINX_RUNNER`がvalgrindを指すときに、送るリクエストを減らします。`test.sh`は、mrubyを`MRB_GC_STRESS`(メモリの確保のたびにフルGC)でビルドするので、valgrindの下では、これらのケースの1つのリクエストに0.1から0.3秒かかります。何を減らすかは、`test/t/cases/_event_change_client.rb`と`test/t/cases/mcp_checks.rb`の先頭のコメントにあります。減らすのは、同じコードをもう一度通るだけのリクエストです。2つのケースが通るngx_mrubyとgemのCのコードの関数、行、分岐は、どちらの量でも同じです。`--coverage`を付けたビルド(`NGINX_EXTRA_CC_OPT`、`NGINX_EXTRA_LD_OPT`、`NGX_MRUBY_CFLAGS`、`NGX_MRUBY_LDFLAGS`)と、1つの`EVENT_CHANGE_SEED`を使い、gcovで測りました。減らすものを変えたら、測り直してください。`TEST_SH_VALGRIND_FULL=1`を指定すると、valgrindの下でも全部を送ります。

### nginxがlistenするまで待つ

`test.sh`は、テストのnginxを`$NGINX_RUNNER build/nginx/sbin/nginx &`でバックグラウンドで起動します。そして、nginxがTCPの接続を受け付けるようになってから、最初のリクエストを送ります。そのために、`test.sh`は`test/t/cases/_wait_for_listen.rb`をCRubyで2回実行します。

- nginxを起動する前に、このスクリプトは、下に挙げるポートで接続を受け付けるプロセスが無くなるまで待ちます。別のプロセスがlistenするポートがあると、起動の後の待ちが、nginxがいなくても成功してしまいます。そのため、`NGINX_HEATTIME`秒の後もまだ接続を受け付けるポートがあると、実行は、そのポートを挙げて失敗します。

  ```text
  wait_for_listen: before nginx starts, 1 of 33 ports still accept connections after 60.05 seconds (limit 60.00): 18080; another process listens on them
  ```

- nginxを起動した後に、このスクリプトは、すべてのポートが1回ずつ接続を受け付けるまで、0.1秒ごとに各ポートへ接続します。そして、かかった時間を出力します。時間は、nginxを起動した直後のスクリプトの開始から数えます。

  ```text
  wait_for_listen: nginx (pid 1234) accepted connections on all 33 ports after 0.21 seconds (limit 60.00)
  ```

  nginxのプロセスが先に終わったときと、`NGINX_HEATTIME`秒が過ぎたときは、スクリプトは失敗し、まだ接続を拒んだポートを挙げます。

  ```text
  wait_for_listen: nginx (pid 1234) ended after 0.47 seconds, before it accepted connections on 33 of 33 ports: 18080, 18081, ...; see its output above and logs/error.log
  wait_for_listen: nginx (pid 1234) did not accept connections within 60.00 seconds (NGINX_HEATTIME) on 33 of 33 ports: 18080, 18081, ...
  ```

対象のポートは、`http {}`のサーバーのポートです。具体的には、下の「ポート」で説明するコピーの`test/conf/nginx.conf`と`test/conf/conf.d/*.conf`にある、すべての`listen`ディレクティブのポートを、`TEST_SH_PORT_OFFSET`でずらしたものです。2026年10月30日の時点で、`next`には57個あります。nginxは、設定をすべて読んだ後に、listenするソケットをすべて1つのループで開きます。このループは`ngx_open_listening_sockets()`です。そのため、1つのポートが開いていれば、ほとんどの場合、ほかのポートも開いています。それでも、1つのポートにかかるのは1回の接続で、1ミリ秒を大きく下回ります。すべてのポートを調べると、最初のソケットと最後のソケットの間に隙間が残りません。また、インストールした設定に届かなかった`conf.d`のフラグメントも見つけられます。`test/conf/nginx.stream.conf`と`test/conf/conf.d/stream/`にある、`stream {}`のポートは対象から外します。streamのサーバーに接続すると、そのサーバーのセッションのコードが動くからです。たとえば、12352のサーバーの`Nginx::Stream::Async.sleep 3000`が動きます。そして、ケースは、そのコードが`error.log`に書くものを読みます。nginxは、streamのソケットを同じループで、`http {}`のソケットの直後に開きます。また、streamのポートに接続する最初のテストは、`test/t/ngx_mruby.rb`の多くのHTTPのテストが通った後に動きます。`Nginx::Server#add_listener`と`Nginx::Stream.add_listener`が加えるポートも、同じループで開きます。これらのポートは調べません。

`NGINX_HEATTIME`は、2つの待ちのそれぞれの上限で、単位は秒です。`test/t/cases/_workers.rb`の待ちと、`test/t/cases/_tcp_client.rb`(ケースのファイルの`tcp_client`)の1つの接続の上限でもあります。デフォルトは60です。CIは、valgrindの下のセルで180に設定します。`test/t/cases/number_strings.rb`の512000桁のリクエストが、x86-64のrunnerのvalgrindの下で、45秒から85秒かかったからです(2026年12月25日の夜間の実行)。どの待ちも、nginxがlistenするか応答すると、すぐに終わります。そのため、値を大きくして時間が余計にかかるのは、失敗する実行だけです。`NGINX_RUNNER=valgrind NGINX_HEATTIME=10 sh test.sh`のように小さい値を設定したコマンドは、10秒たってもnginxがlistenしていないと失敗します。その時点で最初のリクエストを送っていたら、そのリクエストは拒否され、`Errno::ECONNREFUSED`になっていたはずです。valgrindの下の`number_strings.rb`のように、1つのリクエストにその値より長くかかるときも失敗します。

デフォルトの値は、次の測定に基づきます。2026年10月19日に、`master`の03aad7031からビルドしたテストのnginxを、`test.sh`と同じ方法で起動しました。nginxは1.31.6で、ngx_mrubyは静的なモジュールです。環境は、Ubuntu 22.04のコンテナです。コンテナを動かしたaarch64のホストにはCPUが11個あり、ほかのビルドのためにロードアベレージが約15でした。そして、上のスクリプトを使って、すべてのポートが接続を受け付けるまでの時間を測りました。

- `NGINX_RUNNER=exec`で10回起動すると、各回0.10から0.11秒でした。つまり、すべてのポートが、2巡目の試行で接続を受け付けました。スクリプトは0.1秒ごとに接続を試します。
- `NGINX_RUNNER=valgrind`で5回起動すると、2.27から2.61秒でした。valgrindは3.18.1です。

CIでは、valgrindの下のセルが、起動から10秒たってもまだ設定を読んでいました。そのセルは、x86_64のランナーでnginx 1.28.3を動かしていました。`test.sh`がSIGTERMを送ったときのvalgrindのレポートでは、nginxは`ngx_conf_parse()`の中にいました。[その実行](https://github.com/matsumotory/ngx_mruby/actions/runs/37181065564)の報告は、[#564](https://github.com/matsumotory/ngx_mruby/pull/564#issuecomment-5977252444)にあります。この時間は、次のときに長くなります。CIのランナーの負荷が高いとき、valgrindの下で動かすとき、sanitizerのビルドを使うとき、読む設定が多いときです。valgrindの下では、ここではvalgrindなしの20倍を超える時間がかかりました。sanitizerのビルドの時間は、ここでは測っていません。60秒は、そのCIの実行で見た10秒の6倍で、上のvalgrindの下でいちばん遅かった起動の約23倍です。

上限があると、次のような競合が起きることがあります。

- 起動が上限より遅いと、nginxがいずれ起動するはずでも、実行は失敗します。遅い環境では、`NGINX_HEATTIME`を上げてください。待ちはnginxがlistenした時点で終わるので、上限を上げて時間が余計にかかるのは、nginxが終了せずにハングしたときだけです。nginxが終了したときは、スクリプトがすぐに報告します。
- listenしているソケットは、まだ動いているハンドラではありません。nginxがlistenすると、カーネルはすぐに接続を受け付けます。テストのnginxは`master_process off`の1つのプロセスで、どの接続を読むよりも前に、`init_worker`のフックを実行します。その間、最初のリクエストは、nginxが読むまでソケットのbacklogで待ちます。テストのクライアントの`SimpleHttp`(`test/t/client.rb`)はタイムアウトなしで読むので、クライアントも同じく待ちます。
- nginxは後で、スクリプトが待つ間に試した接続を1つずつ読みます。そして、接続がリクエストの無いまま閉じられていると分かると、その接続を閉じます。これらの接続ではハンドラは動きません。nginxは、これらの接続について、`error.log`に`debug`の行だけを書きます。

### nginxを止める

`test.sh`は、自分が起動したnginxのプロセスだけを、そのpidで止めます。`test.sh`は、`killall`や`pkill`のようにプロセスの名前でシグナルを送りません。そのため、ほかのチェックアウト、ソークテスト、nginx-tests、ほかのユーザーのnginxのプロセスは動き続けます。1台のマシンで`test.sh`を2つ実行するには、別々のポートが要ります。説明は下の「ポート」にあります。同じポートを使うと、上の「nginxがlistenするまで待つ」にあるように、2つ目の実行は起動の前の待ちで失敗します。

- `test.sh`は終了するときに、テストのnginxにSIGTERMを送って止め、そのプロセスが終わるまで待ちます。終了するのは、最後のケースの後、失敗の後、SIGHUP、SIGINT、SIGTERMを受けたときです。その後、`test.sh`は、止めるのにかかった時間と、nginxの終了ステータスを出力します。nginxの終了ステータスは、`test.sh`の終了ステータスを変えません。

  ```text
  test.sh: nginx (pid 374) ended within about 0.1 seconds of the first SIGTERM; SIGTERM sent 1 times
  test.sh: nginx (pid 374) exit status 0
  ```

  シェルは、シグナルのtrapを、そのとき動いているコマンドが終わった後にだけ実行します。そのコマンドは、nginxを待つ処理、`test/t/ngx_mruby.rb`、実行中のケースのファイルなどです。そのため、nginxを止める処理は、そのコマンドが終わったときに始まります。また、対話的でないシェルは、`&`で実行するコマンドを、SIGINTを無視する状態で起動します。そのため、`sh test.sh &`はSIGINTでは止まりません。代わりにSIGTERMを送ってください。

- `test.sh`は、シグナルを送る前に毎回、そのpidがまだこのチェックアウトの`build/nginx/sbin/nginx`を動かしているかを確かめます。`ps -ww -o args=`で読んだそのpidのコマンドラインにその絶対パスが含まれていれば、`test.sh`は、そのpidがnginxを動かしていると判断します。valgrindの下でも同じです。シェルは、終わったバックグラウンドのプロセスを回収します。そのため、nginxがクラッシュした後は、止める時点で、そのpidが別のプロセスのものになっていることがあります。`test.sh`は、そのようなpidを終わったプロセスとして扱い、シグナルを送りません。

  ```text
  test.sh: nginx (pid 374) had ended before the stop; no signal sent
  ```

- `test.sh`は、nginxを起動する前に`build/nginx/logs/nginx.pid`を読みます。`BUILD_DYNAMIC_MODULE`では、このファイルは`build_dynamic/...`にあります。前の実行がnginxを止める前にkillされると、そのnginxは動き続けます。このファイルは、そのnginxのpidを持っています。上の確認で、そのプロセスがこのチェックアウトの`build/nginx/sbin/nginx`を動かしていれば、`test.sh`は同じ方法でそのプロセスを止めます。ほかのプロセスには触れません。

  ```text
  test.sh: stopping the nginx (pid 7) that an earlier run left running
  test.sh: logs/nginx.pid names pid 7, which does not run /path/to/build/nginx/sbin/nginx; left running
  ```

テストのnginxは`master_process off`の1つのプロセスです。このプロセスは、`ngx_single_process_cycle()`のループで、イベントを処理した後にだけシグナルを調べます。シグナルハンドラが`ngx_terminate`を設定し、ループは`ngx_process_events_and_timers()`が戻った時点で終わります。シグナルを調べた後、次の`epoll_wait()`の前にSIGTERMが届くと、そのSIGTERMは待ちを中断しません。タイマーも接続も無いと、`epoll_wait()`は時間の制限なしに待ちます。そのときnginxは、`signal 15 (SIGTERM) received`をログに書き、動き続けます。マスタープロセスには、この隙間がありません。マスタープロセスは、`sigsuspend()`でシグナルを待ちます。SIGTERMの後もワーカーがまだ動いていると、マスタープロセスは、終了のコマンドをワーカーに送り直します。送り先は各ワーカーのソケットペアで、ワーカーのイベントループがこのソケットペアを監視しています。この書き込みに失敗したときだけ、マスタープロセスはSIGTERMを送ります。送り直す間隔は50ミリ秒から始まって2倍ずつ延び、間隔が1秒を超えると、マスタープロセスはSIGKILLを送ります。SIGKILLを送るのは、最初のシグナルから約1.6秒後です。この処理は`ngx_master_process_cycle()`にあります。`test.sh`は、1つのプロセスのnginxにシグナルを送り直して、マスタープロセスと同じように止めます。プロセスがまだ動いていれば、`test.sh`は、最初のSIGTERMの1、3、7、15、31秒後にSIGTERMを送り直します。`epoll_wait()`の間にSIGTERMが届くと、待ちは終わります。`test.sh`がSIGKILLまでマスタープロセスより長く待つのは、テストのnginxがvalgrindの下で動くことがあるからです。valgrindは終了時にリークを調べるので、SIGKILLを送ると、そのレポートが失われます。`NGINX_STOPTIME`秒の後に、`test.sh`はSIGKILLを送ります。`NGINX_STOPTIME`のデフォルトは60です。そして、`test.sh`は次の行を出力します。

```text
test.sh: nginx (pid 374) did not end within 60 seconds (NGINX_STOPTIME) after 6 SIGTERM; sent SIGKILL
```

その後、`test.sh`は終了ステータス1で終了します。`test.sh`は、これらの時間を、`sleep 0.1`と`ps`の繰り返しで数えます。そのため、実際の時間は、出力する時間より少し長くなります。`test/t/cases/_second_instance.rb`の2つ目のnginxも1つのプロセスで、このnginxはSIGQUITで止め、シグナルを同じように送り直します。

実行がこの隙間に当たる頻度を、2026年10月29日に測りました。テストのnginxは、`next`の`c9c49023e`からビルドしました。nginxは1.31.6で、ngx_mrubyは静的なモジュールです。このnginxを、`test.sh`と同じ方法で起動しました。環境は、CPUが11個あるaarch64のホストで動かした、Ubuntu 22.04のコンテナの中でした。

- テストのnginxを800回起動し、それぞれに1回SIGTERMを送りました。400回は、1つのリクエストにレスポンスが返った直後に送りました。残りの400回は、3つのリクエストを送ってから0から20ミリ秒後に送りました。nginxは毎回、1回のSIGTERMで終わりました。隙間は、`ngx_terminate`の確認から`epoll_wait()`の呼び出しまでです。その間にあるのは、デバッグのログを1行書く処理と、タイマーのツリーを検索する処理だけです。そのため、この規模のループでは、隙間に当たりません。
- gdbをテストのnginxにアタッチし、nginxがリクエストの接続を閉じるまで待ちました。そして、次の`ngx_epoll_process_events()`の呼び出しでnginxを止め、そこでSIGTERMを届けました。そのとき、イベントもタイマーも残っていませんでした。その呼び出しは`timer=-1`でした。nginxは`signal 15 (SIGTERM) received from ..., exiting`をログに書き、続けて`epoll timer: -1`を書きました。そして、10秒後もまだ動いていました。2回目のSIGTERMで、nginxは0.1秒以内に終わりました。これは、[#600](https://github.com/matsumotory/ngx_mruby/pull/600)の`7926f72`で`test.sh`を実行したときと同じ状態です。その実行では、nginxはSIGTERMをログに書き、20分間`epoll_wait()`の中に留まりました。

### ポート

スイートのポートは、12345から12399までと、18080から18399までの数です。次のポートがこれにあたります。

- `test/conf/`にある`listen`ディレクティブのポート
- `add_listener`に渡すアドレスのポート
- `test/t/cases/_second_instance.rb`が起動する2つ目のnginxが使う、18116、12357、12385から12388
- `test/t/cases/config_hooks.rb`が起動するnginxが使う18158
- `test/t/cases/stream_duplicate_hooks.rb`の`nginx -t`が使う12398
- `test/conf/workers/`の設定で`test/t/cases/_workers.rb`が起動する、複数のワーカーのnginxが使う、18180、18181、18185、18288、18289、18302、18369、12357、12379、12393。12357は、`_second_instance.rb`とは別のときに使います
- UDPのセッションのヘルパーの`_udp_wait_session.rb`と`_udp_wait_reload.rb`が、それぞれのupstreamを含めて使う、12393から12396。この2つのヘルパーは、ワーカーのケースが始まる前に終わります
- `test/t/cases/_agent_proxy_client.rb`、`test/t/cases/_agent_reference.rb`、`test/t/cases/home_gateway.rb`が動かすLLMのモックのupstreamが使う、12372と12373
- `test/t/cases/home_gateway.rb`が動かすMCPサーバーのモックが使う18248
- `test/t/cases/_event_filter_client.rb`が動かすSSEのupstreamが使う18213
- `test/t/cases/_event_change_client.rb`が動かすSSEのupstreamが使う18296
- `test/t/cases/_body_reader_client.rb`が動かすupstreamが使う18232
- `test.sh`が`TEST_SH_OTEL`のときに起動する`test/t/cases/_otel_receiver.py`のOTLPレシーバーが使う18229([OpenTelemetry](#opentelemetry))
- `test/t/ngx_mruby.rb`にあるstreamだけのテストが使う12399
- HTTP/3が使うUDPの、`test/t/cases/http2_http3.rb`の18173、`test/t/cases/signature_http_message.rb`の18274、`test/t/cases/event_change.rb`の18286、`test/t/cases/filter_stop.rb`の18307、`test/t/cases/request_body_limit_http2_http3.rb`の18343、`test/t/cases/rack_env.rb`の18355。同じ番号のTCPのポートは、それぞれのケースのHTTP/1.1とHTTP/2が使います([HTTP/2とHTTP/3](#http2とhttp3))
- `test/t/cases/_upstream_resolve.rb`のDNSサーバーが使うUDPの18372
- テストと、`test/html/`にあるフックのスクリプトと期待する出力が挙げるポート

`test/t/cases/_first_byte.rb`のupstreamのサーバーは、システムが選ぶ空きポートでlistenします。そのポートは、上の2つの範囲より大きい番号です。

`TEST_SH_PORT_OFFSET`は整数で、デフォルトは0です。この変数を設定すると、これらのポートがすべて同じ数だけずれます。そのため、2つのチェックアウトが、それぞれ別のオフセットで、1台のマシンで同時に`test.sh`を実行できます。

```console
$ TEST_SH_PORT_OFFSET=1000 sh test.sh    # 13345 to 13399 and 19080 to 19399
```

`test.sh`は、設定をインストールする前に`test/t/cases/_stage.rb`を実行します。このスクリプトは、`test/t`、`test/conf`、`test/html`、`test/soak/mock_llm.rb`、`test/soak/http_client.rb`を`build/nginx/harness/test/`にコピーします。`BUILD_DYNAMIC_MODULE`では、コピー先は`build_dynamic/...`です。コピーにあるすべてのテキストファイルで、2つの範囲の数は、その数にオフセットを足した数になります。対象は5桁で書いた数で、その隣に数字、英字、`_`が無いものです。

```text
stage: copied 164 files to /path/to/build/nginx/harness/test; 593 port numbers moved by 1000
```

その後、`test.sh`は、コピーから設定とフックのスクリプトをインストールし、コピーのポートを待ちます。そして、コピーの`test/t/ngx_mruby.rb`とケースのファイルを実行します。テストは、`suite_path`を使って、コピーのCRubyのヘルパーを実行します。`suite_path`は`test/t/cases/_prelude.rb`にあり、`test/t/ngx_mruby.rb`にも自分で使う`suite_path`があります。`suite_path`は、スイートのパスを`TEST_SH_STAGE_DIR`につなげます。`TEST_SH_STAGE_DIR`は、`test.sh`が設定するディレクトリです。ケースを`test.sh`の外で実行するときのように、この変数が無いと、`suite_path`はチェックアウトのパスを返します。テストは今も、チェックアウトの最上位から実行します。設定が、フックのスクリプトを、最上位からの相対パスの`build/nginx/html/<name>.rb`で指すからです。オフセットが0なら、コピーは元のファイルと同じです。

ポートをずらす規則はテキストの置き換えなので、新しいテストでは、次のことを必ず守ってください。

- ポートは、2つの範囲のどちらかの5桁の数で書いてください。また、これらの範囲の数は、ポートか、テストが同じファイルの集まりにある数と比べる値にだけ使ってください。このような数を`18_132`のように`_`を入れて書くと、置き換えの規則では見つからないので、`_stage.rb`はファイルと行を挙げて失敗します。計算で作るポートは、その5桁の部分が範囲にあるときだけずれます。オフセットが1000なら、`18110 + 1`は`19110 + 1`になります。一方、`18000 + 110`と、文字列から作るポートはそのままです。ポートの数をそのまま書いてください。
- 範囲の中の数で、ポートでないものが1つあります。`test/conf/conf.d/20-filter-connection.conf`は`f.output 12345`を出力し、`test/t/cases/filter_connection.rb`は、ボディを`'12345'`と、その長さを`'5'`と比べます。両方のファイルが同じようにずれるので、このケースは今も、`Filter#output`がIntegerを`to_s`で5バイトに変換することを確かめます。
- オフセットは、すべてのポートを10000から65535の間に保ち、すべての数を5桁のままにする値にしてください。そのようなオフセットは-2345から47136までで、それ以外のオフセットでは`_stage.rb`が失敗します。また、オフセットは、ポートをほかの実行のポートから離しておく値にしてください。ソークテストのポートは12360から12362で、`SOAK_PORT_BASE`で決まります。性能の比較のポートは12370から12372で、`PERF_PORT_BASE`で決まります。nginx-testsのポートは8000から8999です。オフセットが0だと、`test.sh`と性能の比較は、どちらも12372を使います。

2つの実行には、2つのオフセットのほかに、2つのチェックアウトが要ります。1つのビルドのディレクトリには、1つのテストのnginxと、そのログと、そのスイートのコピーが入るからです。2つのオフセットは、2つの実行の範囲を離しておく必要があります。18080から18399の範囲には320個の数があるので、オフセットの差は320以上にします。オフセットの差が5681から6054のとき、一方の実行の12345から12399の範囲は、もう一方の実行の18080から18399の範囲に重なります。差の符号は問いません。5681は18080 - 12399で、6054は18399 - 12345です。そのため、差はこの区間に入らないようにします。オフセットが14368を超えると、18080から18399のポートは、Linuxがデフォルトでエフェメラルポートに使う範囲に入ります。14368は32767 - 18399で、その範囲は32768から60999です。その範囲では、nginxがbindする前に、クライアントのソケットがそのポートを取ることがあります。例のオフセットの0と1000は、3つの条件をすべて満たします。

### HTTP/2とHTTP/3

HTTP/2とHTTP/3では、nginxはリクエストをフレームで受け取ります。リクエスト行とヘッダの行では受け取りません。ヘッダとリクエストボディを読むコードも、レスポンスを書く出力のフィルターも、バージョンごとに別のnginxのコードです。`test/t/cases/http2_http3.rb`は、同じリクエストをHTTP/1.1、HTTP/2、HTTP/3で1つのserverに送り、どのバージョンでもngx_mrubyから同じレスポンスが返ることを確かめます。

nginx：`test.sh`は、nginxのconfigureのオプション(`NGINX_DEFAULT_OPT`)に`--with-http_v2_module`と`--with-http_v3_module`を足します。CIのセルを含め、スイートのすべてのビルドが対象です。`http2`ディレクティブにはnginx 1.25.1以降が、http3のモジュールにはnginx 1.25.0以降が要ります。`next`がビルドするのは、nginx 1.30と1.31です。http3のモジュールには、OpenSSL 1.1.1以降が要ります([ngx_http_v3_module](https://nginx.org/en/docs/http/ngx_http_v3_module.html))。OpenSSLが3.5.1より古いと、nginxはQUICにOpenSSLの互換レイヤーを使います。互換レイヤーはearly data(0-RTT)に対応しません([QUIC and HTTP/3](https://nginx.org/en/docs/quic.html))。このページのDockerの手順で使うUbuntu 22.04のOpenSSL 3.0.2では、nginxは互換レイヤーを使います。CIのセルは、OpenSSL 3.5.10をビルドします(全セルのうち1つは4.1.1)。3.5.10と4.1.1では、nginxは互換レイヤーを使いません。このケースはearly dataを送らないので、どちらのビルドでも同じリクエストを流します。これらのオプションより前にconfigureしたビルドのディレクトリは、古い設定のままです。`build/nginx-X.Y.Z/objs/Makefile`を消し、`ONLY_BUILD_NGX_MRUBY`を付けずに`test.sh`を流してください([テストを実行する](#テストを実行する))。`test.sh`は、インストールの後に`nginx -V`でconfigureのオプションを読み、2つのモジュールのどちらかが無ければ、消すファイルを挙げた1行を出して止まります。

クライアント：`test/t/client.rb`の`HttpVersions`は、1つのリクエストを専用の接続でHTTPSで送り、ステータス、ヘッダ、ボディと、応答したバージョンを返します。

- HTTP/1.1とHTTP/2は`curl`(`--http1.1`、`--http2`)で送ります。curlはALPNでバージョンを選びます。curlにはHTTP/2の対応が要ります(`curl --version`の`Features`の`HTTP2`)。Ubuntu 22.04とrunnerのcurl(7.81.0、nghttp2付き)と、macOSの`/usr/bin/curl`は対応しています。
- HTTP/3は`test/t/cases/_h3_client.py`で送ります。このスクリプトは[aioquic](https://github.com/aiortc/aioquic)を使い、`python3`(3.10以降)で動きます。`test.sh`は、nginxを起動する前に、aioquicと、aioquicが依存するパッケージを`python3 -m pip install --only-binary :all: --require-hashes --target build/h3client -r test/h3/requirements.txt`で入れます。`BUILD_DYNAMIC_MODULE`では、入れる先は`build_dynamic/h3client`です。`test/h3/requirements.txt`が変わると、入れ直します。そのため、最初の実行には、nginx.orgとGitHubへの接続に加えて、pip(Ubuntuでは`python3-pip`)とPyPIへの接続が要ります。`python3`が無いとき、Pythonが3.10より古いとき(macOSの`/usr/bin/python3`は3.9です)、pipが無いときは、`test.sh`は入れる前に、何が足りないかを示す1行を出して止まります。HTTP/3のケースを飛ばすことはしません。pipは、入れるすべてのファイルを、`test/h3/requirements.txt`にあるsha256と照合し、wheelだけを入れます(`--only-binary`)。sdistからビルドすると、ハッシュで確かめないビルド用のツールを入れることになり、CのコンパイラとRustも要るからです。PyPIには、これらのバージョンのwheelが、x86-64とarm64のLinux(glibc 2.28以降かmusl 1.2)と、arm64のmacOS(11以降)向けにあります。ほかのマシン(FreeBSD、NetBSD、IntelのCPUのMac。cryptography 50.0.2にはIntelのMac向けのwheelがありません)では、pipは`No matching distribution found`で止まります。2026年11月26日に、arm64のMacで動かしたUbuntu 22.04のコンテナでは、これらのパッケージを入れるのに約5秒かかりました。

  `test/h3/requirements.in`は、各パッケージのバージョンを固定します。`python3 test/h3/lock.py`は、`requirements.in`をもとに、そのバージョンでPyPIにあるすべてのファイルのハッシュを付けて、`test/h3/requirements.txt`を書きます。aioquic 1.3.0は、公開からDependabotが待つ7日(`.github/dependabot.yml`)を過ぎたリリースのうち、Ubuntu 22.04のPython 3.10向けのwheelがある最新のリリースです。1.4.0から1.9.0はPython 3.11を求めます。Dependabotはこれらのファイルを更新しません。バージョンを変えるときは、`lock.py`で`requirements.txt`を書き直し、スイートを流して、PRを作ります。

  curlもHTTP/3を送れますが、Ubuntu 22.04とrunnerのcurlはHTTP/3なしでビルドされています(`Features`に`HTTP3`がありません)。HTTP/3に対応したcurlを使うには、各セルでcurlをngtcp2とnghttp3と一緒にビルドするか、コンテナのイメージから取る必要があります。Homebrewの`/opt/homebrew/bin/curl`はHTTP/3に対応していますが、どのマシンでも同じクライアントを使えば、マシンの間で結果を比べられます。

ケース：`test/conf/conf.d/78-http2-http3.conf`には、ポート18173のserverが1つあります。TCP(TLS、`http2 on`。ALPNでHTTP/1.1かHTTP/2を選びます)とUDP(`listen 18173 quic`、HTTP/3)の両方で受けます。`test.sh`が待つのはTCPのポートだけなので([nginxがlistenするまで待つ](#nginxがlistenするまで待つ))、`quic`のlistenには、同じserverのTCPのlistenと同じ番号を使います。`master`では18173はauto-sslのケースのポートですが、`next`にそのケースは無く、このケースは`next`にだけあります。ケースは、リクエストごとに、まず、リクエストが求めたバージョンでレスポンスが返ったことを確かめます。別のバージョンに切り替わったときに、ケースが通ってしまわずに失敗するようにするためです。そのうえで、どのバージョンでも同じになるはずの値を確かめます。

| パス | ngx_mrubyがすること |
|---|---|
| `/protocol` | `$server_protocol`(`HTTP/1.1`、`HTTP/2.0`、`HTTP/3.0`) |
| `/content` | コンテンツハンドラが、ステータス(201)とContent-Typeとヘッダを1つ設定し、`Nginx.rputs`を2回呼んで、ボディを2つに分けて書く |
| `/headers_in` | `Nginx::Headers_in`が、リクエストのヘッダを読み、1つ足し、1つ消す。Hostヘッダも読み、`$http_host`と同じ値を返す。HTTP/1.1とHTTP/2ではホストを返し、HTTP/3では`nil`を返す。HTTP/3では、nginxは`:authority`を`$host`に使い、Hostヘッダを足さない |
| `/headers_out` | `Nginx::Headers_out`が、ヘッダを設定し、置き換え、消す。Content-Typeと相対のLocationも設定し、nginxがLocationを絶対のURLにする |
| `/precondition/...` | 前提条件を満たさないリクエストにnginxが返す412が、ボディを書くハンドラ、ボディを書かないハンドラ、アクセスハンドラ、静的なファイルで同じになる |
| `/body` | コンテンツハンドラがリクエストボディを読んで返す。10バイトのボディと、何回かの読み込みかフレームに分かれて届く100,000バイトのボディ。`Nginx::Request#body`はnginxの`$request_body`で、どのバージョンでも、一時ファイルに置いたボディでは空になる。そのため、このlocationは`client_body_buffer_size`を128kにする |
| `/filter` | コンテンツハンドラの出力に、ヘッダのフィルターがヘッダを1つ足し、ボディのフィルターがボディを書き換える |
| `/sleep` | コンテンツハンドラが、`Nginx::Async.sleep`で待ってから応答する |
| `/sub_request` | コンテンツハンドラからの`Nginx::Async::HTTP.sub_request` |
| `/handshake` | serverのSSL handshake handlerが、リクエストごとの接続で1回ずつ動き、クライアントが送ったサーバー名とTLS 1.3を受け取った |

このケースで確かめないもの：early data(0-RTT)、Encrypted Client Hello(`docs/proposals/v3-plan.md`の項目「Confirm HTTP/3 and ECH paths call the SSL handshake handler」の残りの半分。nginxの`ssl_ech_file`にはOpenSSL 4.0以降が要ります。4.0以降をビルドするのは、全セルのうちOpenSSL 4.1.1のセルだけです。ほかのセルのOpenSSLは3.5.10で、このページのDockerの手順では3.0.2です)、複数のワーカーでのHTTP/3(nginxは`quic`のlistenに`reuseport`を要します)。

### OpenTelemetry

`test/t/cases/guide_observability.rb`は、ガイド「OpenTelemetryでリクエストを追跡する」([docs/ja/guides/observability.md](../guides/observability.md))のサンプルを動かします。nginxの[`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)は、リクエストのspanを送ります。そのspanの属性の変数には、mrubyのlogハンドラが使用量を代入します。ケースは、OTLPレシーバーが受け取ったspanを比べます。このモジュールはngx_mrubyに入っていないので、`test.sh`は、`TEST_SH_OTEL=1`のときだけモジュールをビルドし、ケースを動かします。

```console
$ TEST_SH_OTEL=1 sh test.sh
$ TEST_SH_OTEL=1 BUILD_DYNAMIC_MODULE=1 sh test.sh   # the configuration of the cell of CI
```

モジュール：`test.sh`は、[nginx/nginx-otel](https://github.com/nginx/nginx-otel)を、`test.sh`の`NGX_OTEL_COMMIT`のコミットで`build/nginx-otel/src`に取得します(`BUILD_DYNAMIC_MODULE`では`build_dynamic/...`)。次に、自分でビルドしたnginxの`objs`ディレクトリを`cmake -DNGX_OTEL_NGINX_BUILD_DIR=`に指定し、ターゲット`ngx_otel_module`をビルドして、`ngx_otel_module.so`をインストールしたnginxの`modules/`にコピーします。同じconfigureの`objs`に合わせてビルドしたモジュールは、そのnginxのモジュールのシグネチャを持つので、静的ビルドのnginxも`--with-compat`なしで読み込めます。固定したコミットは、gRPC v1.49.4とopentelemetry-cpp v1.23.0を固定しており、CMakeは初回にそれらを`build/nginx-otel/build/_deps`に取得します(約630MB)。2回目からは、取得したソースからビルドし直します(`FETCHCONTENT_UPDATES_DISCONNECTED`)。そのため、nginxをconfigureし直すと、新しい`objs`に合わせたモジュールになります。ビルドには、CMake 3.16.3以降、C++のコンパイラ、`pkg-config`、c-aresのヘッダ(`libc-ares-dev`。gRPCは、システムのc-aresとOpenSSLを使ってビルドされます)と、nginxのOpenSSLが要ります。制約は2つあります。

- gRPC v1.49.4はOpenSSL 4.1.1でビルドできないので、OpenSSL 4ではこのケースを動かしません。
- `--with-openssl-src`では、nginxは自分でビルドしたOpenSSLを、モジュールはシステムのOpenSSLをリンクするので、1つのプロセスに2つのOpenSSLのライブラリが読み込まれます。このケースは、システムのOpenSSLでだけ動かします。

ビルドが失敗すると、`test.sh`はcmakeかmakeの出力を出して止まります。`TEST_SH_OTEL=1`のときは、モジュールが無いと実行は失敗し、ケースを飛ばすことはしません。

レシーバー：`test/t/cases/_otel_receiver.py`は、[grpcio](https://pypi.org/project/grpcio/)と[opentelemetry-proto](https://pypi.org/project/opentelemetry-proto/)の生成コードで動くOTLP/gRPCのレシーバーです。受け取ったspanを、1つずつJSONの1行として`build/nginx/logs/otel_spans.jsonl`に書きます。`test.sh`は、HTTP/3のクライアントと同じように([HTTP/2とHTTP/3](#http2とhttp3))、`python3 -m pip install --only-binary :all: --require-hashes --target build/otelreceiver -r test/otel/requirements.txt`でパッケージを入れ、このファイルが変わると入れ直します。`test/otel/requirements.in`がバージョンを固定し、`python3 test/h3/lock.py test/otel`が、そのバージョンでPyPIにあるすべてのファイルのハッシュを付けて`requirements.txt`を書きます。`test.sh`は、nginxより先にレシーバーをポート18229で起動し、listenするまで待ち(上限は`NGINX_HEATTIME`秒)、終わるときにpidで止めます。設定のフラグメントは1秒ごとにspanを送り(`interval 1s`)、ケースは、決まった時間ではなく、自分のトレースのspanが届くまで最大60秒待ちます。

設定：`test/conf/conf.d/101-guide-observability.conf`には、`http`ブロックの`otel_exporter`と、ポート18228のserverがあります。モジュールのディレクティブを含むので、`TEST_SH_OTEL`が無いとき、`test.sh`は設定をインストールする前に、スイートのコピーからこのファイルを消します。ケースは、動かなかったことを表示します。

```text
guide_observability: not run, because TEST_SH_OTEL is not set ("OpenTelemetry" in docs/test/README.md)
```

`TEST_SH_OTEL=1`のとき、`test.sh`は`load_module modules/ngx_otel_module.so;`でモジュールを読み込みます。動的ビルドでは、ngx_mrubyのモジュールの後に読み込みます。この順序で、ケースが確かめることは変わりません。ngx_mrubyは、自分のlogハンドラをlogフェーズの先頭に置き、リクエストの終わりにspanの属性を読むモジュールのlogハンドラより先に動かすからです。

ケースが確かめること：1つのリクエストが、イベントフィルタを通って、イベントフィルタのガイドにあるモデルAPIの代わりのserver(ポート18226)へ中継されます。ケースは、クライアントが4つのイベントをそのまま受け取ることと、`X-Trace-Id`にトレースのID(`$otel_trace_id`)があることを確かめます。そのうえで、そのトレースのspanが届くのを待ち、spanの名前、リソースの`service.name`、ステータスと、`gen_ai.*`の属性(操作、プロバイダ、2つのモデル、ストリーミングかどうか、2つのトークン数)を、`test/html/guide_observability.expected`と比べます。リクエストにはヘッダ`X-Mock-Cache-Read: 100`があり、代わりのserverは、25の`input_tokens`とは別に、キャッシュから読んだ入力トークン数を100と返します。属性の値は125です。ほかの6つのリクエストは、`message_start`のメッセージをヘッダ`X-Mock-Message`で送ります。`input_tokens`が無いとき、属性は`-`のままです。読めない値(2回書かれたモデル、数でないキャッシュのトークン数)があっても、読めるほかの値は失いません。

CI：このケースを動かすのは、マトリクスのすべてのセルを動かす実行(毎晩の実行、タグの前の確認、ラベル`full-matrix`、`base`なしの「Run workflow」)だけで、そのうちの1つのセルだけです。そのセルは、nginx 1.30.9の動的モジュールで、インストールしたOpenSSL 3.5.10を使い、`--with-openssl-src`を使いません。`test.yml`のステップ「Install the build tools of ngx_otel_module」が、このセルで`cmake`、`pkg-config`、`libc-ares-dev`、`libre2-dev`を入れ、ステップ`script`が`TEST_SH_OTEL`を設定します。同じセルはPRの標準の4セルの1つでもあるので([実行するジョブの選択](#実行するジョブの選択))、条件には実行の種類(`build`が`full`)とセルの両方を使います。ラベルの無いPRの実行では、このケースは動きません。理由は、ビルドが約630MBを取得してセルの時間を数分延ばすこと(下に計測)と、手元で流せる検査は手元で流すというCIの決まりです。入力`valgrind`を付けた毎晩の実行では、このセルのうちケースを含む組のジョブが、モジュールを読み込んだnginxをvalgrindの下で動かします。`test.sh`は、`TEST_SH_PART`の組にケースが無ければ、モジュールをビルドしません。

手元で流すとき：PRの作者は、変更が次のファイルのどれかを変えるとき、PRをreadyにする前にこのケースを流し、結果を「How was this tested」に引用します。

- `src/http/ngx_http_mruby_module.c`(logフェーズの順序と`mruby_variable`)、`src/http/ngx_http_mruby_var.c`(`Nginx::Var`)、`src/http/ngx_http_mruby_event.c`(イベントフィルタ)
- `nginx_version`と、`test.yml`のマトリクスのnginxのバージョン
- このケースのファイル：`test.sh`の`TEST_SH_OTEL`の部分、`test/otel/`、`test/t/cases/_otel_receiver.py`、`test/t/cases/guide_observability.rb`、`test/conf/conf.d/101-guide-observability.conf`、`test/html/guide_observability*`のスクリプトと期待する値、このケースを動かす`test.yml`のステップ

macOSでは、CIのセルと同じようにOpenSSL 3.5.10をインストールしたUbuntu 22.04のLinuxのコンテナで、ツリーのコピーに対して流します。

```sh
D=$HOME/ngx_mruby-otel   # any directory outside the checkout
rm -rf "$D" && mkdir -p "$D" && git archive HEAD | tar -x -C "$D"
# The nginx of the cell, as the step "script" of test.yml writes it.
printf 'NGINX_SRC_MAJOR=1\nNGINX_SRC_MINOR=30\nNGINX_SRC_PATCH=9\nNGINX_SRC_VER=nginx-1.30.9\n' > "$D/nginx_version"
docker run --rm -v "$D:$D" -w "$D" ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev python3-pip cmake pkg-config libc-ares-dev libre2-dev >/dev/null && (cd /tmp && curl -sSfL https://www.openssl.org/source/openssl-3.5.10.tar.gz | tar -xz && cd openssl-3.5.10 && ./config --prefix=/usr/local --libdir=lib --shared zlib -fPIC no-tests >/dev/null && make -j"$(nproc)" build_sw >/dev/null && make install_sw install_ssldirs >/dev/null && ldconfig /usr/local/lib) && TEST_SH_OTEL=1 BUILD_DYNAMIC_MODULE=1 NUM_THREADS_ENV=4 sh test.sh'
```

2026年12月9日に、arm64のMacで動かしたUbuntu 22.04のコンテナ(Docker Desktop、CIと同じ`NUM_THREADS_ENV=4`)では、ビルドのディレクトリでの初回のモジュールのビルドに、gRPCとopentelemetry-cppの取得を含めて211秒かかりました。同じビルドのディレクトリでの2回目の`test.sh`では、4秒でした。初回のビルドの後、このケースを含む`test.sh`全体は221秒でした。

OpenTelemetry Collectorで確かめるとき：ガイドには、Collectorの設定と、それを使った実行の出力があります。CollectorはCIのどのジョブも起動しません。ガイドの設定、イメージ、属性のどれかを変えたときに、この確認を流します。上の`docker run`のコマンドで、`--rm`の後に`--name ngx-otel`を、`sh test.sh`の後に` && sleep infinity`を書き、実行の後もコンテナを残します。次に、別の端末で、ガイドのCollectorをそのコンテナのネットワークで起動し、nginxの送り先をCollectorのポートに変えて、リクエストを送ります。

```sh
D=$HOME/ngx_mruby-otel   # the directory of the run above
G="$D/docs/guides/observability.md"
sed -n '/title="collector.yaml"/,/^```$/p' "$G" | sed '1d;$d' > "$D/collector.yaml"
docker run -d --name ngx-otelcol --network container:ngx-otel -v "$D/collector.yaml:/etc/otelcol/config.yaml:ro" "$(grep -o 'otel/opentelemetry-collector:[^ ]*' "$G")"
docker exec -w "$D" ngx-otel sh -c '
  sed -i "s/127.0.0.1:18229/127.0.0.1:4317/" build_dynamic/nginx/conf/conf.d/101-guide-observability.conf
  build_dynamic/nginx/sbin/nginx > /dev/null 2>&1 &
  curl -sS --retry 20 --retry-connrefused --retry-delay 1 -H "Content-Type: application/json" -H "X-Mock-Cache-Read: 100" -d "{\"model\":\"mock-claude-large\",\"stream\":true}" http://127.0.0.1:18228/v1/messages
  sleep 3'
docker logs ngx-otelcol 2>&1 | grep -A 34 'Span #0'
docker rm -f ngx-otelcol ngx-otel
```

出力には、ガイドに載せた属性が、別のIDと時刻で出ます。

### CIのvalgrind

`.github/workflows/test.yml`の`build`のマトリクスは、各セルで`test.sh`を実行します。どのセルがvalgrindの下でnginxを動かすかは、実行の種類によって違います。

- `build`マトリクスを実行する場合、全セルを動かす場合も標準の4セルだけの場合も、1つのセルがvalgrindの下でnginxを動かします。[実行するジョブの選択](#実行するジョブの選択)を参照してください。そのセルは、ngx_mrubyを静的なモジュールとして組み込んだnginx 1.31.11を、`--with-openssl-src`なしでビルドします。マトリクスは、このセルに`VALGRIND_ON_EVERY_RUN`を与えます。このセルは、`build (1.31.11, valgrind, 1/3)`、`build (1.31.11, valgrind, 2/3)`、`build (1.31.11, valgrind, 3/3)`の3つのジョブで実行します。マトリクスがそれぞれに`TEST_SH_PART`を与え、3つを合わせてスイートの全体を流します([テストを実行する](#テストを実行する))。各ジョブは自分のvalgrindのログを確かめ、`ci-ok`は3つとも必要とします。sanitizerを使わないほかのセルは、`NGINX_RUNNER=exec`でnginxを直接動かします。sanitizerのセルは、AddressSanitizerとUndefinedBehaviorSanitizerを付けてビルドしたnginxを動かします。説明は次の節にあります。
- `test.yml`を入力`valgrind`を付けて手動で実行すると、sanitizerのセルを除くすべてのセルが、valgrindでnginxを動かします。そのどれも、上と同じように3つのジョブで実行します。どのセルも同じスイートを流すので、それより少ないジョブに分けると、PRのセルがそうだったように、ジョブの上限に達するからです。sanitizerのセルは1つのジョブのままです。

  ```console
  $ gh workflow run test.yml --ref next -f valgrind=true
  ```

- 夜間の実行：`.github/workflows/valgrind-nightly.yml`が毎日18:23 UTC、日本時間03:23に、上の項目の`valgrind`入力を付けた`test.yml`の実行を起動し、終了を待って、その実行が失敗したら失敗します。GitHubの定期実行はデフォルトブランチのファイルから動くため、#674で入った`master`のファイルが`master`と`next`の実行を起動します。PRでは起動しません。`test.yml`か`test/valgrind.supp`を変えるPRは、PR自身の実行で、valgrindのセルを1つ動かします。すべてのセルをvalgrindの下で動かすには、次の夜間の実行を待つか、そのブランチで`valgrind-nightly.yml`か、`valgrind`入力を付けた`test.yml`を「Run workflow」で実行します。この実行は必須チェックの`ci-ok`を出さず、ジョブの名前は`ci-ok (valgrind)`です。[実行するジョブの選択](#実行するジョブの選択)を参照してください。

valgrindの下のセルの時間は、ほとんどがスイートの時間で、スイートとともに延びます。2026年12月23日には、このセルが`timeout-minutes`の60分のうち59分51秒かかり、そのうち54分がケースのファイルだったので([実行51270130107](https://github.com/matsumotory/ngx_mruby/actions/runs/51270130107))、2つのジョブに分けました。12月27日には、その1つ目が60分に達し、2つ目は37分かかりました([実行52143310207](https://github.com/matsumotory/ngx_mruby/actions/runs/52143310207))。12月26日の夜間の実行でも、valgrindの下の20のジョブのうち2つが60分に達しました([実行51989598969](https://github.com/matsumotory/ngx_mruby/actions/runs/51989598969))。そのため、このセルは3つのジョブで実行します。ジョブがテストの前にすること(OpenSSL、mruby、nginxのビルド)は、後の2つの実行で3〜10分でした。`ngx_otel_module`をビルドするセルでは、どのジョブにも、そのビルドの7〜8分が加わります([OpenTelemetry](#opentelemetry))。

その後、いちばん長い2つのケースの`event_change.rb`と`mcp_checks.rb`は、valgrindの下で送るリクエストを減らしました([テストを実行する](#テストを実行する))。ubuntu:22.04のコンテナ(linux/arm64)で、`event_change.rb`は1133秒から582秒に、`mcp_checks.rb`は534秒から434秒になりました。`test/t/cases/_part.rb`の重さでは、各ジョブのテストは29分です。runnerの速さには2倍の差があります。2026年12月25日の夜間の実行[51829159893](https://github.com/matsumotory/ngx_mruby/actions/runs/51829159893)にある2/2の10個のジョブで、`event_change.rb`は677秒から1422秒かかりました。

valgrindの下のセルは、`NGINX_HEATTIME=180`を付けて`test.sh`を流し、次のオプションでnginxを動かします。この値は[nginxがlistenするまで待つ](#nginxがlistenするまで待つ)で説明しています。

```sh
valgrind --error-exitcode=99 --keep-debuginfo=yes --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect --suppressions=test/valgrind.supp --log-file=$RUNNER_TEMP/valgrind/valgrind.%p.log
```

`--keep-debuginfo=yes`は、動的モジュールの関数の名前をレポートに残します。nginxは、valgrindがレポートを書く前に動的モジュールを外します。このオプションが無いと、リークのレポートにあるngx_mruby、mruby、gemのフレームは`???`になり、`test/valgrind.supp`のエントリーで名前を指定できません。

`test/ci/changes.sh`が`build`を`standard`か`full`と判定したら(標準の4セルと同じく、コードかテストを変えるとき)、作者がPRをreadyにする前に、このオプションでvalgrindの下のテストスイートを手元で流します。valgrindのセルは、同じ検査をx86-64のrunnerでもう一度流します。手元では、専用のチェックアウトで流してください。たとえば`git archive HEAD | tar -x -C DIR`で作ります。同じチェックアウトでsanitizerのビルドをすると、別のフラグでビルドしたmrubyが残るからです。valgrindにはLinuxが要ります。macOSでは、そのチェックアウトの最上位のディレクトリで、Linuxのコンテナを使って流します。

```console
$ docker run --rm --init -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev python3-pip valgrind >/dev/null && mkdir -p build/valgrind && NGINX_HEATTIME=180 NGINX_RUNNER="valgrind --error-exitcode=99 --keep-debuginfo=yes --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect --suppressions=$PWD/test/valgrind.supp --log-file=$PWD/build/valgrind/valgrind.%p.log" sh test.sh && grep -h "ERROR SUMMARY" build/valgrind/valgrind.*.log | sed "s/^==[0-9]*== //" | sort | uniq -c'
```

Linuxでは、パッケージを入れた後の、引用符の中のコマンドを流します。最後のコマンドは、`ERROR SUMMARY`の行を種類ごとに、その行を持つログの数とともに出力します。下のステップ「Check the valgrind reports」と同じく、どの行もエラーの数が0で、少なくとも1つのログにその行がなければなりません。`--init`を付けると、テストが残したプロセスを、コンテナのinitのプロセスが回収します。

このコマンドと、sanitizerの節のコマンドは、Ubuntu 22.04のOpenSSL(`libssl-dev`のOpenSSL 3.0.2)でビルドします。一方、CIのどのセルも、`libssl-dev`を外し、ソースからビルドしたOpenSSL 3.5.10でビルドします。全セルのうち1つだけは、4.1.1でビルドします([実行するジョブの選択](#実行するジョブの選択))。この違いは、CIのセルが受け持ちます。

valgrindは、起きたメモリのエラー1つごとに、エラーを1つ数えます。メモリのエラーは、不正な読み込みか書き込み、初期化していない値による条件分岐かシステムコール、不正な解放か対応しない解放です。また、valgrindは、種類が`definite`か`indirect`のloss recordのうち、`test/valgrind.supp`がsuppressしないもの1つごとに、エラーを1つ数えます。nginxが終了するとき、valgrindは、エラーの数と、異なるスタックの数を、`ERROR SUMMARY`の行に出力します。valgrindは、異なるスタックをcontextsと呼びます。たとえば、20のリクエストが動かしたハンドラで不正な読み込みがあると、この行は`20 errors from 1 contexts`になります。`--error-exitcode=99`を付けると、エラーの数が0でないとき、valgrindは99で終了します。`test.sh`は、nginxを止めたときに、nginxの終了ステータスを出力します。valgrindがエラーを数えた後は、`test.sh: nginx (pid 374) exit status 99`です。説明は[nginxを止める](#nginxを止める)にあります。しかし、`test.sh`は、この終了ステータスを自分の終了ステータスに含めません。そのため、ステップ「Check the valgrind reports」は、代わりにログを読みます。このステップは各ログを出力します。そして、少なくとも1つのログに`ERROR SUMMARY`があり、すべての`ERROR SUMMARY`でエラーの数が0のときだけ通ります。それ以外では失敗します。`ERROR SUMMARY`が1つも無いセルも失敗します。そのセルでは、valgrindがレポートを書き終えていません。

possibly lostのブロックは、スタックとともに出力されますが、エラーにはなりません。`master_process off`のテストのnginxが終了する時点で、nginxはcycleのプールを破棄しています。残るのは、`ngx_event_process_init()`が確保した接続とイベントの配列、`ngx_crc32_table_init()`のテーブル、まだ開いている接続のプールです。valgrindは、これらのブロックの途中を指すポインタしか見つけないので、これらをpossibly lostとして報告します。その数は、nginxが終了するときに開いている接続によって変わります。2026年10月29日のCIの実行[40819115837](https://github.com/matsumotory/ngx_mruby/actions/runs/40819115837)、[40820233191](https://github.com/matsumotory/ngx_mruby/actions/runs/40820233191)、[40821209339](https://github.com/matsumotory/ngx_mruby/actions/runs/40821209339)では、valgrindの下の16のセルが、それぞれ5ブロックの85,440バイトから8ブロックの86,208バイトまでを報告しました。ngx_mrubyを静的なモジュールとして組み込んだnginx 1.31.6のセルは、この3つの実行で、5、7、7ブロックを報告しました。ngx_mruby、mruby、gemのどれかがブロックを指す最後のポインタを失うと、そのリークはdefinitely lostになります。そのため、そのセルは失敗します。ngx_mrubyがfinalizeしないリクエストや接続は、nginxが終了するまで、そのプールを持ち続けます。valgrindはそのプールをpossibly lostとして報告するので、そのセルは失敗しません。実行40824899601では、終了時にまだ開いていたupstreamの接続のプールが、possibly lostでした。そのプールを確保したときのスタックには、`ngx_mrb_post_fiber`があります。このようなリークを調べるのは`soak`ジョブです。このジョブは、ワーカーの接続、タイマー、ファイルディスクリプタを、サンプルの間で比べます。説明は[メモリのソークテスト](#メモリのソークテスト)にあります。

`test/valgrind.supp`がsuppressするのは、nginx自身の確保と、mrubyの正しい呼び出しへの報告1つだけです。各エントリーには、スタックと、コメントに書いた理由があります。今あるエントリーの1つは、`ngx_set_environment()`が確保する環境変数です。nginxは、終了時にこれをわざと確保したまま残します。この処理は`nginx.c`の`ngx_cleanup_environment()`と`ngx_cleanup_environment_variable()`にあります。環境変数は、配列と、`NAME=value`の形の項目ごとのコピーから成り、コピーを指すのは配列だけです。この項目には、設定の`env NAME=value;`と、nginxが自分で設定する変数があります。配列は、どのセルでもdefinitely lostになります。大きさは8バイトで、1.30の系列では16バイトです。16バイトはnginx 1.30.6で観察したもので、1.30.8までに`src/core/nginx.c`と`src/event/quic/ngx_event_quic_bpf.c`は変わっていません。`test.sh`のように`--with-http_v3_module`を付けてビルドしたnginx 1.30.6は、`quic_bpf`がoffでも、そのような変数`NGINX_BPF_MAPS`を1つ設定します。valgrindは、そのコピーを、`test/t/cases/_workers.rb`のワーカーごとに16バイトのindirectly lostと報告します。この報告は、夜間の実行[45876222175](https://github.com/matsumotory/ngx_mruby/actions/runs/45876222175)と[46049657554](https://github.com/matsumotory/ngx_mruby/actions/runs/46049657554)で出ました。nginx 1.31.8は、`quic_bpf`がoffのあいだ、この変数を設定しません。最後のエントリーはリークではありません。OpenSSLをソースからビルドするセルで、valgrind 3.18.1は、`memcpy`の範囲が重なっていると報告します。その呼び出しは、mrubyの`mrb_float_to_str()`にある`memmove`です。gccは、この`memmove`に`__memmove_chk`の呼び出しを出力し、`memmove`は範囲の重なりを許します。この報告は、夜間の実行[46484983771](https://github.com/matsumotory/ngx_mruby/actions/runs/46484983771)で出ました。エントリーを加えるのは、レポートのスタックと、そのブロックがngx_mrubyのものでない理由か、その呼び出しが正しい理由があるときだけです。ngx_mruby、mruby、gemのフレームを持つリークは、suppressしません。

<a id="2つのsanitizerの下でテストを実行する"></a>

## 2つのsanitizerでテストする

`test/ci/changes.sh`が`build`を`standard`か`full`と判定したら(標準の4セルと同じく、コードかテストを変えるとき)、作者がPRをreadyにする前に、AddressSanitizerとUndefinedBehaviorSanitizerを有効にする`-fsanitize=address,undefined`でビルドしたテストスイートを、手元で流します。CIのマトリクスのsanitizerのセルは、同じフラグでビルドし、x86-64のrunnerでもう一度流します。ただし、`-DNGX_HAVE_NONALIGNED=1`は付けません。x86-64では、nginxの設定がこのマクロを定義するからです(下で説明します)。セルが使うのはOpenSSL 3.5.10です([CIのvalgrind](#ciのvalgrind)のdockerのコマンドの後の説明を参照してください)。手元では、専用のチェックアウトで流してください。たとえば`git archive HEAD | tar -x -C DIR`で作ります。フラグだけを変えても、既存のmrubyのビルドは作り直されないからです。Linuxでは、gccかclangを使い、次のようにします。

```console
$ sudo sysctl -w vm.mmap_rnd_bits=28     # ASan and the kernel's high-entropy ASLR do not mix
$ export NGINX_EXTRA_CC_OPT="-fsanitize=address,undefined -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC -DNGX_DEBUG_MALLOC -DNGX_HAVE_NONALIGNED=1"
$ export NGINX_EXTRA_LD_OPT="-fsanitize=address,undefined"
$ export NGX_MRUBY_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
$ export NGX_MRUBY_LDFLAGS="-fsanitize=address,undefined"
$ export ASAN_OPTIONS="detect_leaks=1"
$ export LSAN_OPTIONS="suppressions=$PWD/test/lsan.supp"
$ export UBSAN_OPTIONS="print_stacktrace=1:suppressions=$PWD/test/ubsan.supp"
$ NGINX_RUNNER=exec sh test.sh
$ grep -HnE 'ERROR: (AddressSanitizer|LeakSanitizer)|runtime error:|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)' $(find build/nginx/logs $(ls -d build/nginx/second_instance 2>/dev/null) -type f -name '*.log')
```

macOSでは、そのチェックアウトの最上位のディレクトリで、Linuxのコンテナを使って流します。`sysctl`の行が設定するのは、コンテナが共有するカーネルの値で、コンテナからは変えられません。先に値を読みます。

```console
$ docker run --rm ubuntu:22.04 cat /proc/sys/vm/mmap_rnd_bits
```

28以下なら、何もしなくて構いません。28より大きければ、そのカーネルが動くところ(コンテナのランタイムのLinuxのVM)で28に設定します。CIのsanitizerのセルも、ビルドの前に`sudo sysctl -w vm.mmap_rnd_bits=28`を実行します。これより大きいと、ASanのシャドウメモリの配置が失敗するからです。

```console
$ docker run --rm --init -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev python3-pip >/dev/null && export NGINX_EXTRA_CC_OPT="-fsanitize=address,undefined -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC -DNGX_DEBUG_MALLOC -DNGX_HAVE_NONALIGNED=1" NGINX_EXTRA_LD_OPT="-fsanitize=address,undefined" NGX_MRUBY_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" NGX_MRUBY_LDFLAGS="-fsanitize=address,undefined" ASAN_OPTIONS=detect_leaks=1 LSAN_OPTIONS=suppressions=$PWD/test/lsan.supp UBSAN_OPTIONS=print_stacktrace=1:suppressions=$PWD/test/ubsan.supp && NGINX_RUNNER=exec sh test.sh && ! grep -HnE "ERROR: (AddressSanitizer|LeakSanitizer)|runtime error:|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)" $(find build/nginx/logs $(ls -d build/nginx/second_instance 2>/dev/null) -type f -name "*.log")'
```

このコマンドは、`test.sh`が通り、`grep`がレポートを1行も見つけなかったときに0で終わります。コンテナのコンパイラは、sanitizerのセルと同じく、Ubuntu 22.04のgcc 11です。

Linuxのコマンドの最後の行は、CIのそのセルにあるステップ「Check for sanitizer reports」が読むファイルを、同じパターンで読みます。このステップは、パターンに一致する行があると失敗します。レポートは、それを書いたプロセスのstderrに出ます。そのstderrは、次のファイルのうちのどれかです。

| ファイル | 誰のstderrか |
|---|---|
| `build/nginx/logs/error.log` | テストのnginxが、ログを開いた後に出すstderr。終了時のリークのレポートも含む |
| `build/nginx/logs/stderr.log` | テストのクライアントのstderr。クライアントは`test/t/ngx_mruby.rb`とケースのファイルで、`test.sh`がそのstderrをこのファイルへリダイレクトする。そのため、テストがstderrをリダイレクトせずに起動するプロセスのstderrも、ここに入る。そのプロセスは、`nginx -t`、streamだけのテストの`nginx -s quit`、ログを開く前のnginxである |
| ほかの`build/nginx/logs/*.log` | テストが専用のログを持たせて起動するnginxのプロセスが、そのログを開いた後に出すstderr。streamだけのテストの`stream_only.error.log`がこれにあたる。このテストは、nginxを`daemon on`で実行します。 |
| `build/nginx/second_instance/<mode>/*.log` | `test/t/cases/_second_instance.rb`が起動する2つ目のnginx。ファイルは`error.log`、`stderr.log`、`stdout.log` |

`test.sh`がケースのファイルより前で止まったときは、`build/nginx/second_instance/`がありません。そのときステップは、ほかのファイルを読み、このディレクトリが無いことを出力します。このステップは、`*.log.bak`のファイルを読みません。`test.sh`は、前の実行のログを、同じディレクトリのこれらのファイルに残します。テストのnginxが`error.log`を開く前に出したレポートは、次の段落にあるように、端末に出ます。CIでは、`script`のステップの出力に出ます。

`NGINX_EXTRA_CC_OPT`と`NGINX_EXTRA_LD_OPT`は、nginxの`--with-cc-opt`と`--with-ld-opt`の後ろに足されます。`NGX_MRUBY_CFLAGS`と`NGX_MRUBY_LDFLAGS`は、mrubyのビルドに渡ります。sanitizerとvalgrindを一緒に使わないでください。nginxは、設定を読み込んだ後に、stderrを`error.log`へ送ります。そのため、nginxが設定をパースする間に動くコードのレポートは、`error.log`でなく端末に出ます。そのようなコードは、ディレクティブのハンドラ、スクリプトのコンパイル、`mruby_init_code`です。両方を読んでください。`test/ubsan.supp`には、nginx自身から出るレポートと、mruby-onig-regexpの`Regexp`のエンジンであるOnigmoから出るレポートが、それぞれの理由とともに挙げてあります。その中には、nginxのリクエスト行のパーサ(`src/http/ngx_http_parse.c`)、HTTP/2のモジュール、QUICのコード(`src/http/v2/`、`src/event/quic/`)の`alignment`のレポートもあります。nginxの設定が`NGX_HAVE_NONALIGNED`を定義するx86では、これらのコードは、メソッドの4文字を読むときと、フレームとパケットの16ビットと32ビットの数を読み書きするときに、どのオフセットでも1回のloadかstoreを使います。後の2つのコードは、`test/t/cases/http2_http3.rb`のHTTP/2とHTTP/3のリクエストが通ります。arm64のnginxは、`NGX_HAVE_NONALIGNED`の定義が無ければ、1バイトずつ扱います。上のコマンドはこのマクロを定義するので、arm64で流しても、CIのx86-64のセルと同じくこれらのレポートが出ます。Onigmoの`regexec.c`も、コンパイルした正規表現のオペランドを同じように読みますが、x86のときだけです。`test/t/cases/regexp_match_variables.rb`は、nginxの中で正規表現のマッチを行います。このレポートは、`--platform linux/amd64`を付けて流すと出ます。

この一覧は`UBSAN_OPTIONS`で効きます。ワーカープロセスでは、`test/ubsan_options.c`で効きます。UBSanのランタイムは、プロセスの最初のレポートのときに、起動時の環境変数が入っているメモリから`UBSAN_OPTIONS`を読みます。nginxは、そのメモリの上にワーカーのプロセス名を書きます。そのため、`NGINX_EXTRA_LD_OPT`に`undefined`を含む`-fsanitize=`があると、`test.sh`は、このファイルをコンパイルしてnginxにリンクします。このファイルの関数`__ubsan_default_options()`は、`print_stacktrace=1`と`test/ubsan.supp`のパスを返します。ランタイムは、どのプロセスでも、`UBSAN_OPTIONS`より先にこの文字列を読みます。マスタープロセスのあるnginxを起動するテストが、このために自分で用意するものはありません。

`test/lsan.supp`は、起動時にオプションを読むLeakSanitizerのための一覧です。nginxは、`cycle->connections`と、`ngx_event_process_init`で確保する2つのイベントの配列を解放しません。終了時にLeakSanitizerがこれらをレポートするかどうかは、これらの外にまだこれらを指すものがあるかどうかで決まります。そのため、抑制が無いと、nginx自身が確保したメモリのために実行が失敗することがあります。CIが使うgcc 11のランタイムでは、抑制したブロックはほかのものを隠しません。LLVMのランタイムとgcc 12以降は、抑制したブロックをルートとしても扱います。そのため、これらのランタイムでは、これらの配列からしかたどれないブロックまで、レポートされなくなります。

`NGX_DEBUG_PALLOC`と`NGX_DEBUG_MALLOC`は、nginxのマクロです。`NGX_DEBUG_PALLOC`が無いと、nginxのプールは、1回の`malloc`でブロックを確保し、小さい領域をそのブロックの中に隣り合わせに割り当てます。1つの領域から隣の領域へはみ出すアクセスは、ブロックの中に収まるので、ASanはレポートしません。このマクロを付けると、`ngx_palloc()`と`ngx_pnalloc()`は、割り当てのたびに`malloc`を呼びます。そのため、ASanは、割り当てた領域の終わりを越えるアクセスをレポートします。`ngx_pfree()`も小さい領域を解放するようになるので、ASanは、解放した後のアクセスもレポートします。`ngx_pnalloc()`は、アラインメントをそろえずにバイト列の領域を返す関数ですが、このマクロを付けると、`malloc`のそろった領域を返します。そのため、この領域を構造体や整数として使うコードがあっても、UBSanは、そのアラインメントの誤りをレポートしません。UBSanを使うセルは、ほかにありません。`NGX_DEBUG_MALLOC`を付けると、スラブアロケータは、共有メモリのゾーンを初期化するときにゾーンのメモリを0xA5で埋め、チャンクを解放するときにそのチャンクを0xA5で埋めます。ASanは、共有メモリのゾーンの中の割り当てと解放を監視しません。その代わり、解放したチャンクを読むと0xA5のバイトが返るので、読んだ値を見るテストで気づけます。2つのマクロを渡すのは、nginxのビルドだけです。ngx_mrubyも、nginxのビルドの中でコンパイルされます。ほかのセルは、この2つのマクロを付けません。そのため、valgrindの下で動かすセルのプールは、マクロ無しでビルドしたnginxと同じように動きます。

## configureの<wbr>OpenSSLの<wbr>オプション

`test/configure_openssl_src_test.sh`は、OpenSSLのバージョンだけを書いたソースツリーを用意し、専用のディレクトリで、`--with-openssl-src`、`--with-openssl-rpath`、`--with-openssl-opt`を付けた`./configure`を動かします。確かめるのは、動的ビルドがnginxに渡す共有ライブラリのディレクトリ、`configure`が止まる値、OpenSSLのビルドのオプション、オプションが変わったときに`make`がビルドし直すものです。何もビルドせず、1分ほどで終わります。

```console
$ sh test/configure_openssl_src_test.sh
```

これを動かすCIのジョブはありません。`configure.in`か`Makefile.in`の変更では、作者が、PRをreadyにする前に手元で流します。

## nginx自身のテストスイートnginx-tests

`sh test/nginx-tests/run.sh`は、nginx自身のテストスイートである[nginx-tests](https://github.com/nginx/nginx-tests)を、`prove`で3回実行し、結果を比べます。nginxのバージョンは、`nginx_version`が指定するものです。

| 実行 | nginx | 比べる相手 | 違いが示すこと |
|---|---|---|---|
| `plain` | ngx_mrubyを入れない | | nginx自身か、スイートか、マシンの条件で失敗するもの |
| `mruby` | ngx_mrubyを入れ、ngx_mrubyには何も設定しない | `plain` | どのディレクティブも使っていないのに、このモジュールがnginxを変えること |
| `code` | `mruby`と同じバイナリ。スイートのすべての設定に、ngx_mrubyのハンドラとフィルタを加える | `mruby` | コードが変えていないレスポンスを、ハンドラかフィルタが変えること |

2つのバイナリは、同じソースから、同じオプションでビルドします。

- `run.sh`は、最初に`test.sh`を`TEST_SH_SKIP_TESTS=1`で実行します。`test.sh`は、mrubyを`-DMRB_GC_STRESS`でビルドし、gemと、`test.sh`のnginxを`build/`にビルドして、インストールの後で止まります。`test.sh`のオプションは[テストを実行する](#テストを実行する)にあります。このとき`test.sh`は、テストの設定を書かず、nginxをkillせず、nginxを起動もしません。`run.sh`は`BUILD_DYNAMIC_MODULE`をunsetします。この変数があると、`test.sh`は代わりに`build_dynamic/`へビルドするからです。
- 次に`run.sh`は、実行に使う2つのnginxを、`build_nginxtests/plain/src`と`build_nginxtests/mruby/src`にビルドします。`mruby`のngx_mrubyは静的なモジュールです。オプションは、`test.sh`がnginxに渡したもの(生成した`Makefile`の`NGX_CONFIG_OPT`)に、スイートのテストファイルが必要とするモジュールを足したものです。その一部は、`test.sh`もビルドします。足すモジュールは、`run.sh`の`NGINX_MODULES`にあります。mail、streamのSSLとprereadとrealipとGeoIPのモジュール、オプションのHTTPのモジュール(realip、sub、slice、gunzip、dav、mp4、XSLT、画像フィルタ、perlなど)です。モジュールが無いテストファイルはスキップになるので、これらを足さないと、スキップになったファイルは何も確かめません。サマリーにある`nginx -V`の`configure arguments`の行が、両方のオプションを示します。`nginx -V`の出力は、コンパイラとOpenSSLの行も含めて、ngx_mrubyの2つのモジュールの分だけが違ってかまいません。ほかに違いがあると、結果を比べません(ステータス2)。たとえば、もう一度使う出力のディレクトリの`plain/`が、別のコンパイラでビルドしたものである場合です。そのときは`plain/`を消してください。

テストファイルは、それぞれ自分のnginxの設定を書きます。mrubyのディレクティブを持つ設定はありません。`mruby`の実行では、nginxを起動するたびとリロードするたびに、ngx_mrubyの`mrb_state`ができます。nginxは、設定を読む間に、`http {}`ブロックと`stream {}`ブロックのそれぞれにこの`mrb_state`を作ります。`mrb_state`を作るのは`mrb_open`で、`MRB_GC_STRESS`の下で動きます。`mrb_open`は、mrubyのコアと同梱のgemに含まれるRubyのコードを実行します。各streamのセッションは、ngx_mrubyのaccessのフェーズのハンドラを通りますが、動かすコードはありません。HTTPのフェーズのハンドラとフィルタは、ディレクティブが求めたときにだけnginxに加わります。`src/http/ngx_http_mruby_module.c`の`ngx_http_mruby_handler_init`がフェーズのハンドラを、`ngx_http_mruby_init`がフィルタを加えます。そのため、この実行では、どのリクエストもこれらを通りません。これらを確かめるのが`code`の実行です。

### 3回目の実行のコード

`run.sh`は、`test/nginx-tests/code/http.conf`をスイートのすべての`http {}`ブロックに、`stream.conf`をすべての`stream {}`ブロックに入れます。入れるには、nginx-testsの変数`TEST_NGINX_GLOBALS_HTTP`と`TEST_NGINX_GLOBALS_STREAM`を使います。`http {}`ブロックのディレクティブは、テストファイルのすべてのserverとlocationで有効です。コードは、すべてのリクエストとセッションで動き、スクリプトがよく読むものを読みますが、何も変えません。そのため、コードの無い実行との違いは、どれも原因を調べる必要があります。

| ディレクティブ | コードが読むもの | 結果 |
|---|---|---|
| `mruby_init_worker_code`、`mruby_exit_worker_code`と、streamの同じもの | モジュールの名前。exitのコードは、各ブロックが動いた回数を書く | |
| `mruby_post_read_handler_code` | リクエストライン、ヘッダ1つ | `Nginx::DECLINED` |
| `mruby_server_rewrite_handler_code` | URI、引数、リクエストのすべてのヘッダ | 無し |
| `mruby_rewrite_handler_code` | URI、ファイル名、ドキュメントルート、変数1つ | 無し |
| `mruby_access_handler_code` | URI、`Authorization`、`$remote_addr` | `Nginx::DECLINED` |
| `mruby_content_handler_code` | URI、Content-Type | `Nginx::DECLINED` |
| `mruby_output_header_filter_code` | URI、レスポンスのすべてのヘッダ、`$status` | |
| `mruby_output_event_filter_code` | イベント。スイートにはイベントストリームが無いので、このフィルタは各レスポンスを見るだけ | |
| `mruby_output_body_reader_code` | ボディの全体、そのサイズとContent-Encoding | |
| `mruby_log_handler_code` | URI、`$status`、`$request_time`、`$body_bytes_sent` | |
| `mruby_stream_code` | クライアントのアドレス、セッションのステータス | 無し |

3つのハンドラが`Nginx::DECLINED`を返すのは、その結果がリクエストの扱いを決めるからです。結果が無いと、contentハンドラは空のボディで応答し、post-readハンドラとaccessハンドラは`Nginx::OK`のときと同じように進みます。`Nginx::OK`は、post-readハンドラではそのフェーズを終わらせ、accessハンドラでは`satisfy any`のときにリクエストを許可します([Nginx.return](../../class_and_method/README.md#nginxreturnnginx_status_code))。rewriteハンドラとserver rewriteハンドラは、結果が無くても次へ進みます。

次のものは、それぞれの理由でコードに入れていません。

- ボディフィルタ(`mruby_output_body_filter`)。設計として、ボディの全体がそろうまで、レスポンスのヘッダを送りません。スイートには、レスポンスが分かれて届く場合のファイルが多くあります。そのため多くのファイルで違いが出て、不具合と設計による違いを、比べた結果からは見分けられません
- 待つコード(`Nginx::Async`)。スイートが時間を測るリクエストに、時間を足します。また、待っているstreamのハンドラは、設計として、その間に届いたデータグラムを捨てます
- `mruby_set`と、SSLハンドシェイクのハンドラ。`mruby_set`は、設定が名前を付けた変数に値を入れます。SSLハンドシェイクのハンドラは、`server {}`の証明書を選びます。どちらも、`http {}`ブロックに書いても、テストファイルのserverでは有効になりません

コードを入れると失敗し、入れないと失敗しないファイルは、`test/nginx-tests/code/known.txt`に、失敗したサブテストと理由がそのとおりに書いてあるものを除いて、`run.sh`を失敗させます。理由は、設計による違いを示す「by design」か、不具合を示す「defect」です。「by design」には、その動作を説明している`docs/`の場所を、「defect」には、その不具合を扱う[HANDOFF.md](../../HANDOFF.md)のキューの項目を書きます。書いてあるファイルでほかのサブテストが失敗したときも、そのファイルが通ったときも、`run.sh`は失敗します。そのため、この一覧は、書いてあること以外を隠さず、理由が無くなった後に残ることもありません。書いてある不具合を直す変更は、その行も消します。`summary.md`は、一覧のファイルを理由とともに示します。

### 固定したnginx-testsのコミット

nginx-testsには、リリースもタグもありません。`run.sh`は、`NGINX_TESTS_COMMIT`のコミット`ec44bc80c4bf`をfetchします。これは2026年10月19日の`master`の先頭のコミットで、コミットした日は2026年10月16日です。こうすると、nginx-testsにテストが加わっても、結果が変わるのは、このリポジトリを変えたときだけになります。固定したコミットは、そのためだけのプルリクエストで動かします。そのプルリクエストは、動かす前と後のサマリーを引用します。`nginx_version`を変えたときは、固定したコミットを動かす理由になります。nginx-testsの新しいテストファイルは、新しいバージョンのnginxの機能をテストし、古いバージョンでは自分をスキップするからです。

### nginx-testsを実行する

PRの作者は、変更がnginxのバイナリの入力、`test.sh`、`test/nginx-tests/`のどれかを変えるとき、PRをreadyにする前に`run.sh`を流します。nginxのバイナリの入力を変える変更は、`sh test/ci/changes.sh BASE HEAD`が`code`を`true`にする変更です。作者は、`summary.md`の件数と終了ステータスを、PRの本文の「How was this tested」に引用します。この決まりは、[AGENTS.md](../../../AGENTS.md)の「Build and test」にあります。調べる必要のある違いがあると、`run.sh`は失敗します。たとえば、ngx_mrubyを入れたときだけ、またはコードを入れたときだけ失敗するテストファイルです。そのときは、作者が変更を直します。PRのCIでは、nginx-testsは動きません。

`run.sh`には、Linuxと、root以外のユーザーと、`test.sh`が必要とするものが要ります。root以外のユーザーが要る理由は2つあります。テストファイルは、そのユーザーだけが読めるディレクトリに設定を書きます。また、rootが起動したnginxは、ワーカーを`nobody`で動かします。

パッケージの一覧は、Ubuntu 22.04のものが`test/nginx-tests/packages.txt`にあります。ビルドのパッケージと、テストファイルが使うperlのモジュールとプログラムです。perlのモジュールやプログラムが無いと、それを使うテストファイルは、失敗でなくスキップになります。`NGINX_MODULES`のライブラリが無いと、ビルドが止まります。ただし、GeoIPのライブラリは、2つのうち1つがあればnginxがビルドできます。たとえばlibmaxminddbが無いと、`geoip2.t`と`stream_geoip2.t`がスキップになります。スキップになったファイルは何も確かめません。そこで、`test/nginx-tests/skips.txt`に書いてないスキップは、調べる必要のある違いとして数えます。数え方は下にあります。パッケージが足りないときは、これでわかります。

```console
$ sudo apt-get install --no-install-recommends $(cat test/nginx-tests/packages.txt)
$ sh test/nginx-tests/self-test.sh
$ sh test/nginx-tests/run.sh
```

macOSでは、イメージ`ubuntu:22.04`のLinuxのコンテナで実行します。ツリーのコピーを、同じパスにマウントします。次のコマンドは、パッケージをインストールし、root以外のユーザーで`run.sh`を実行します。

```sh
D=$HOME/ngx_mruby-nginx-tests   # any directory outside the checkout
rm -rf "$D" && mkdir -p "$D" && git archive HEAD | tar -x -C "$D"
docker run --rm -v "$D:$D" -w "$D" ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive xargs -a test/nginx-tests/packages.txt apt-get -qq install -y --no-install-recommends >/dev/null && useradd -m nt && chown -R nt "$PWD" && su nt -c "NGX_MRUBY_COMMIT='"$(git rev-parse HEAD)"' sh test/nginx-tests/run.sh"'
```

最初の実行では、mrubyをビルドし、nginxを3回ビルドします。CIのランナーでは、`run.sh`に6分56秒から7分35秒かかりました。同じコピーで2回目からは、mrubyと、ngx_mrubyを入れないビルドを再利用します。後者を再利用するのは、nginxのバージョンとオプションが同じ間です(`build_nginxtests/plain/build_stamp`)。ngx_mrubyを入れたnginxは、毎回ビルドします。1つのチェックアウトでは、`run.sh`と`test.sh`が同じ`build/`にビルドするので、2つを同時に流さないでください。

テストファイルは、8000から8999のポートのうち自分がロックしたポートで、nginxを起動します。そのため、テストファイルは並列に動きます。並列の数のデフォルトは、`run.sh`が使えるCPUの数の3倍で、最大は12です。CPUの上限があるコンテナでは、その上限で数えます。CPUの数より多く動かすのは、テストファイルが、計算する時間より待つ時間のほうが長いからです。`NGINX_TESTS_JOBS`で、ほかの数を指定できます。`http_listen.t`は、ほかのファイルより先に動きます(`test/nginx-tests/rules.yml`)。このファイルにはポート8182と8183が要ります。並んで動くファイルがこのポートを使っていると、`http_listen.t`は自分をスキップします。テストファイルは`test.sh`のポートを使いません。また、`test.sh`が止めるのは、自分が起動したnginxだけです。詳しい説明は上の「nginxを止める」にあります。

3つの実行は、1つずつ順に行います。2つか3つを同時に行うと短い時間で終わりましたが、時間を測るテストファイルがときどき失敗しました。同じマシンでほかのプログラムが動いているときも、同じことが起きます。スイートがnginxの起動を待つのは5秒までなので、どのファイルも失敗することがあります。そこで`run.sh`は、2つの実行で結果が違ったファイルを、両方の実行でもう一度、1つずつ動かします。もう一度動かしても違うファイルは、調べる必要のある違いです。比べる側の実行で、もう一度動かしたときにスキップになったファイルも、動き直していないので、同じように数えます。違わなかったファイルは、そのようには数えません。ただし、不具合がときどきしか現れないこともあるので、`summary.md`に2回の結果とともに示し、CIでは警告を出します。1つの比較で違ったファイルが10を超えるときは、どのファイルも繰り返さず、すべてを調べる必要のある違いとして数えます。

環境変数は次のとおりです。`NGINX_TESTS_OUT`は出力のディレクトリで、デフォルトは`build_nginxtests`です。`NGINX_TESTS_SRC`は、固定したコミットのnginx-testsのチェックアウトで、変更の無いものです。指定すると、`run.sh`はfetchの代わりにそれを使います。たとえば、github.comに接続できないときに使います。`NGINX_TESTS_JOBS`は並列の数です。`NGINX_TESTS_FILES`は、すべてのテストファイルの代わりに実行するテストファイルで、たとえば`NGINX_TESTS_FILES='access.t proxy.t'`と指定します。`NGX_MRUBY_COMMIT`は、サマリーに書くngx_mrubyのコミットです。デフォルトは、GitHub Actionsでは`GITHUB_SHA`で、それ以外ではチェックアウトの`HEAD`です。`run.sh`に足した引数は`test.sh`に渡り、そこから`./configure`に渡ります。nginx-tests自身の変数も使えます。失敗したファイルのエラーログを読むには、そのファイルだけを、`TEST_NGINX_LEAVE=1`か`TEST_NGINX_CATLOG=1`を付けて実行し直してください。`TEST_NGINX_LEAVE=1`は一時ディレクトリを残し、`TEST_NGINX_CATLOG=1`はログの内容を出力します。

`run.sh`は、次のファイルを`build_nginxtests/`に出力します。

| ファイル | 内容 |
|---|---|
| `summary.md` | 3つの実行の件数、調べる必要のある違い(「Findings」)、一度だけ違ったファイル、`known.txt`のとおりに失敗したファイル、そのほかの失敗したファイル、1つの実行がほかの実行より多く出したnginxのメッセージ、コードの各ブロックが動いた回数、スキップの理由、両方のビルドのconfigureの引数 |
| `only-mruby.txt`, `both.txt`, `only-plain.txt` | 失敗したテストファイルの一覧。順に、ngx_mrubyを入れたときだけ失敗したもの、入れても入れなくても失敗したもの、入れないときだけ失敗したもの |
| `only-code.txt`, `known-code.txt` | コードを入れたときだけ失敗したテストファイルの一覧。順に、調べる必要のあるものと、`known.txt`に書いてあるもの |
| `once-mruby.txt`, `once-code.txt` | ngx_mrubyを入れたとき、またはコードを入れたときに違い、もう一度動かすと違わなかったテストファイルの一覧 |
| `plain/`, `mruby/`, `code/` | 実行ごとの`prove.log`、`tap/`、`results.tsv`、`nginx-V.txt`。`prove.log`は`prove`の出力。`tap/`は各テストファイルが`prove`に渡した出力。`results.tsv`はテストファイルごとに1つのレコードを持ち、レコードはファイル、`passed`か`failed`か`skipped`、スキップの理由か失敗したサブテストの3つから成る。`code/`には`ran.tsv`もあり、各ワーカーが終了するときに書いた回数が入る |
| `repeat/` | もう一度動かしたファイルの名前(`mruby.txt`、`code.txt`)と、比べた2つの実行の同じ出力。たとえば`mruby/mruby/`と`mruby/plain/` |

前の実行の`summary.md`と一覧があるとき、`run.sh`は、最初にその中身を`No results`で始まる文に書き換えます。途中で止まった実行の結果として、前の実行の結果を読まないようにするためです。

`test/nginx-tests/results.pl`は`prove.log`を読みます。proveの「Test Summary Report」にあるファイルのエントリーに、失敗したサブテスト、0以外のwait status、パースのエラーのどれかがあると、そのファイルは失敗です。パースのエラーは、planが無いか、planが間違っている場合です。エントリーにあるのが、通ったTODOのサブテストだけなら、そのファイルは通ったことになります。ログがproveの完全な実行でないとき、`results.pl`は止まります。`test/nginx-tests/compare.pl`は、3つの実行を比べて、一覧とサマリーを書きます。次のものを、調べる必要のある違いとして数えます。

- 比べる相手の実行と結果が違い、もう一度動かしても違うテストファイル。違うとは、次のどれかです
  - 失敗し、相手の実行では失敗していない
  - どちらの実行でも失敗し、相手の実行には無い失敗がある。失敗したサブテストと、ファイルの終わり方(planの間違い、シグナル、違う終了ステータス)を比べる
  - スキップになり、相手の実行ではスキップになっていない。nginxが起動しなかったか、ファイルが必要とするものがマシンに無かったことを示す。たとえば、`http_listen.t`のポート
  - `known.txt`に書いてあり、そのとおりに失敗しなかった
- シグナルで終わったnginxのプロセスで、その数が、比べる相手の実行より多いもの。アラートが出ることを前提にしていて通るテストファイルでも、もう一度動かしたときに起きなくても、数えます。数はログごとに比べます。アラートを前提にするファイルのアラートは、各テストファイルの`tap/`にあり、ほかのファイルのアラートは、まとめて`prove.log`にあります
- ngx_mrubyを入れても入れなくてもスキップになるテストファイルで、そのファイルが出力する理由とともに`skips.txt`に書いてないもの
- コードのブロックが出した例外
- スイートの全体を実行したときは、一度も動かなかったコードのブロックと、`known.txt`にあってスイートに無いファイル

次の2つは、終了ステータスを変えません。

- nginxのマスタープロセスが、終了するときにシグナルかエラーで終わること。たとえば、ngx_mrubyが`mrb_state`を閉じている間に起きる場合です。nginx-testsは、nginxの終了ステータスを見ません。ngx_mrubyのスイートは、自分でnginxを起動するケースで、これを確かめます(たとえば、`test/t/cases/workers.rb`の`master exited 0`)。ここでメモリへの誤ったアクセスがあると、AddressSanitizerとvalgrindの下で実行したスイートがレポートします
- ngx_mrubyを入れたnginxが、入れないnginxの出さないメッセージを出すこと。`summary.md`がこのようなメッセージを示します。テストファイルのエラーログは、上のシグナルを除いて、比べません

`sh test/nginx-tests/self-test.sh`は、nginxを使わずにスクリプトを確かめます。`results.pl`と`compare.pl`は、`test/nginx-tests/self-test/`にある小さなテストファイルの`prove`の出力で確かめます。これらのテストファイルは、わざと通るか、失敗するか、スキップするか、planを壊します。その動きは3つの実行で違い、組み合わせは、`self-test.sh`の先頭のテーブルに書いてあります。`run.sh`は、代わりの小さなスイートで動かして、テストファイルの順番と、繰り返しと、終了ステータスを確かめます。

`run.sh`の終了ステータスは次のとおりです。

| ステータス | 意味 |
|---|---|
| 0 | 3つの実行を行って比べ、調べる必要のある違いが無い。すべての実行で失敗するファイル、`known.txt`のとおりに失敗したファイル、一度だけ違ったファイルがあっても、0のまま |
| 1 | 調べる必要のある違いがある。上の出力をすべて書き、違いを出力する |
| 2 | `compare.pl`が比べられない。結果のファイルが無いか空、実行ごとにテストファイルが違う、2つのnginxの違いがngx_mrubyだけでない、`known.txt`か`skips.txt`の書き方が違う、スイートの全体を実行してもコードが一度も動かなかった、のどれか |
| 3 | 比べる前に`run.sh`が止まった。ほかのディレクトリかrootで実行した、スイートがほかのコミットにあるか変更されている、fetchかビルドが失敗した、ログが`prove`の実行を最後まで記録していない、のどれか |

セルフテストは、4つのステータスを確かめます。2と3は、テーブルにある原因ごとに確かめます。ただし、fetchの失敗は確かめません。最後まで記録していないログは、`results.pl`だけで確かめます。

### CIで実行するnginx-tests

PRでは、nginx-testsは動きません。[nginx-testsを実行する](#nginx-testsを実行する)のとおり、PRの作者が手元で流します。CIに残すのは、`next`の先頭に対する夜間の実行です。`.github/workflows/nginx-tests.yml`は、「Run workflow」のときにだけ、`ubuntu-22.04`でセルフテストと`run.sh`を実行します(`gh workflow run nginx-tests.yml --ref next`)。GitHubがスケジュールを動かすのは、デフォルトのブランチである`master`のワークフローのファイルだけです。`master`にはこのワークフローのファイルが無いので、`master`の`.github/workflows/nginx-tests-nightly.yml`が、毎日19:23 UTC、日本時間04:23に、`next`でこのワークフローを起動し、終了を待ちます。その実行が失敗すると、`nginx-tests-nightly`のジョブも失敗します。`master`の`valgrind-nightly.yml`が`test.yml`の夜間の実行をdispatchするのと同じ形です([CIのvalgrind](#ciのvalgrind))。`nginx-tests-nightly`が失敗したときは、そのジョブのサマリーにある`nginx-tests.yml`の実行のリンクを開くと、結果があります。`nginx-tests.yml`のジョブのサマリーは`summary.md`です。調べる必要のある違いにはそれぞれerrorのアノテーションが、一度だけ違ったファイルにはそれぞれwarningのアノテーションが付きます。アーティファクト`nginx-tests`には、上の出力のうち、nginxのソースのコピーを除いたものが入ります。

ジョブが失敗するのは、調べる必要のある違いがあるときと、セルフテスト、ビルド、fetch、`prove`自身のどれかが失敗したときと、`summary.md`が無いときです。すべての実行で失敗するファイルでは、ジョブは失敗しません。`ci-ok`はこのジョブを必要としません。詳しくは[必須のステータスチェック](#必須のステータスチェック)にあります。readyのPRのCIの実行には、この実行は含まれません。

ランナーでのジョブは、2026年12月23日の3回で、開始から終了まで7分38秒、7分56秒、9分19秒かかりました。内訳は、ビルドが2分21秒から2分45秒、スイートの3つの実行がそれぞれ90秒から101秒です。パッケージは23秒から28秒ですが、いちばん長いジョブでは1分33秒でした。2026年12月22日の夜間の実行は、`NGINX_MODULES`のモジュールを入れずにスイートを2回流して、9分4秒でした。並列に動くテストファイルが12でなく4で、1回に179秒かかっていました。

### nginx-testsの結果

nginx-testsは`ec44bc80c4bf`で、CIの`ubuntu-22.04`(x86_64)で、nginx 1.31.11、gcc 11.4.0、OpenSSL 3.0.2、perl 5.34を使って測りました。「前」は、`test.sh`のモジュールだけを入れ、コードを入れた実行が無かったときの結果です。「後」は、上の3つの実行の結果です。

| | 実行 | テストファイル | 通った | 失敗した | スキップした | 実行したサブテスト |
|---|---|---|---|---|---|---|
| 前([run 51148933764](https://github.com/matsumotory/ngx_mruby/actions/runs/51148933764)、2026年12月22日) | ngx_mrubyを入れても入れなくても同じ | 511 | 353 | 1 | 157 | 5297 |
| 後([run 51356631459](https://github.com/matsumotory/ngx_mruby/actions/runs/51356631459)、2026年12月23日) | `plain`と`mruby`。2つは同じ | 511 | 493 | 3 | 15 | 7513 |
| | `code` | 511 | 487 | 9 | 15 | 7513 |

- ngx_mrubyを入れたときだけ失敗するテストファイルはありません。
- 3つのファイルは、どの実行でも失敗します。つまり、ngx_mrubyを入れないnginxでも失敗します。`control_api.t`(サブテスト79)、`http_resolver.t`(11。「前」の1つの失敗もこれです)、`stream_ssl_preread_protocol.t`(5)です。ほかの2つは、前はスキップになっていました。固定したコミットは、nginx 1.31.11より古いものです。nginx-testsの`a4a6bbd1163e`(2026年12月22日)では、ngx_mrubyを入れないnginxで3つとも通ります。固定したコミットを動かす作業は、[HANDOFF.md](../../HANDOFF.md)のキューにあります。
- 6つのファイルが、コードを入れたときだけ失敗しました。そのうち2つは、次のサブテストとともに`known.txt`に書いてあります。残りの4つは、v3.0.0-rc.5からは通ります。

  | ファイル | サブテスト | 原因 |
  |---|---|---|
  | `error_log.t`、`syslog.t` | 4、5、7と、48 | 設計による違い。ngx_mrubyは、ハンドラのコードを動かすときに`info`のレベルのメッセージを書く([Messages logged around the code of a handler](../../directives/README.md#messages-logged-around-the-code-of-a-handler))。これらのサブテストは、そのレベルのメッセージが決まった数であることを確かめる |
  | `range.t`、`range_clearing.t`、`perl.t`、`image_filter.t` | 31から35、3、16、39 | この実行では、mrubyのヘッダフィルタの後に動くnginxのヘッダフィルタが返したステータスがクライアントに届かず、レスポンスが無いまま接続が閉じた。rangeフィルタの416と、`Content-Length`が`image_filter_buffer`より大きい画像への画像フィルタの415である。v3.0.0-rc.5からは届く([リリースノート](../../releases/v3.0.0.ja.md)の「出力ヘッダフィルタのあるlocationは、末尾を越える範囲に416を返す」) |

- コードのすべてのブロックが動き、例外はありませんでした。post-readハンドラが10088回、accessハンドラが6730回、contentハンドラが2493回、ヘッダフィルタが10455回、ボディリーダーが8880回、logハンドラが10314回、streamのハンドラが997回動きました。
- 1つのメッセージが違います。`json_set.t`で、ngx_mrubyを入れたnginxは`could not build optimal variables_hash`という警告を出し、入れないnginxは出しません。ngx_mrubyは、[mruby_output_event_filter](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)の5つの変数`$mruby_event_*`を、すべての`http {}`ブロックに加えます。このファイルは自分の変数が多いので、合わせると、ハッシュのデフォルトの大きさに収まりません。それでもnginxはハッシュを作り、このファイルは通ります。5つのうち2つをこのファイルの設定で定義すると、ngx_mrubyを入れないnginxも同じ警告を出します。
- まだスキップになるファイルは、`skips.txt`にあるものです。必要なものは、rootが3ファイル、nginx-testsの変数`TEST_NGINX_UNSAFE`が8、Windowsが2、新しいバージョンの`IO::Socket::SSL`が1、OpenSSL 3.5が1です。`TEST_NGINX_UNSAFE`が要るのは、プロセスやコアダンプを残すことがあるもの、時間のかかるもの、ワイルドカードのアドレスで待ち受けるもの、sanitizerの下で動かないものです。`skips.txt`には`ssl_ktls.t`もあります。このファイルは、macOSのコンテナのように、カーネルにkTLSが無いときだけスキップになります。

## mrubyのmasterでテストする

`sh test/mruby-master/run.sh`は、同梱の`mruby/`の代わりに[mruby/mruby](https://github.com/mruby/mruby)の`master`ブランチの先頭を使ってngx_mrubyをビルドし、テストを実行します。ngx_mrubyが動かなくなる変更や、ngx_mrubyが待っている修正を、次の`mruby/`の更新より前に知るためです。結果が要るのはその更新のときなので、毎晩ではなく、手で実行します。PRの検査ではなく、結果によって同梱のmrubyが変わることもありません。

スクリプトは`build/mruby-master/tree`に作ったコピーで作業し、チェックアウトは変えません。

- mrubyのコミットを1つ、履歴なしで取得します。ツリーが指すサブモジュール(コンパイラのPrismのソース)も取得し、コミットを出力します。
- コミットしていない変更も含めてソースをコピーし、`mruby/`を取得したツリーに置き換えます。
- `mruby/`に入れた変更(`AGENTS.md`の「Do not」)のうち、mruby/mrubyのコミットは、その`master`に含まれています。このリポジトリの変更のうち、待つハンドラに必要なもの(`test/mruby-master/vm-break-vmexec.patch`、`src/vm.c`)は、`mruby/`の更新のときと同じく当てます。サマリーには、パッチを当てたかどうかを書きます。当たらないときはパッチなしで続けるので、そのmrubyの`mrb_vm_exec`を読み、パッチを作り直すか、要らなくなっていれば消します。このリポジトリのほかの変更は当てないので、そのテストは、サマリーでは落ちたテストの中に出ます。
- `test.sh`でビルドします。静的モジュール、`nginx_version`のnginx、`test.sh`のオプション(`-DMRB_GC_STRESS`を含む)です。`build_config.rb`はチェックアウトのものなので、このmrubyに無くなったコアのgemがあるとビルドが止まります(同じファイルの`NGX_MRUBY_CORE_GEMS`)。サードパーティのgemは`build_config.rb.lock`のコミットでビルドするので、チェックアウトのテストと違うのはmrubyだけです。rakeはコピーのlockのmrubyの節を書き直し、スクリプトはその差分を出力します。
- `TEST_SH_KEEP_GOING=1 ONLY_BUILD_NGX_MRUBY=1 sh test.sh`で、テストを最後まで実行します([テストを実行する](#テストを実行する))。出力は`build/mruby-master/test.log`に残し、`test/mruby-master/judge.sh`で読みます。

`test/mruby-master/known.txt`は、mrubyのmasterが同梱のmrubyと違う動きをするために落ちるテストの一覧です。1件ごとに、mrubyのコミット、変わった内容、次の`mruby/`の更新で決めることを書きます。つまり、次の更新で決めることの一覧です。テストの期待値は変えません。1行は、`test.sh`が出すテストのファイル名、`: `、報告がそのテストについて出力する行の順です(`test/t/cases/name.rb: Fail: title [iso]`)。一覧にあるテストが落ちても実行は失敗にせず、新しい差があるときだけ失敗にします。失敗になるのは、一覧に無いテストが落ちたとき(`summary.md`に、その行と`Expected`、`Actual`が出ます)と、出力で説明がつかないときです。テスト用のnginxが終了していたか0で終わらなかったとき、テストのファイルが報告を出さずに、またはテストの失敗とは違うステータスで終わったとき、`test.sh`が最後に出す失敗したファイルの数が、判定できた数と違うとき、テストが最後まで流れなかったときが当たります。一覧にあるのに落ちなかったテストは`summary.md`に出るだけで、失敗にはしません。その行を消します。1行は、そのファイルの同じ題名のテストすべてと、そのテスト全体を指すので、一覧にあるテストの別のアサーションが新しく落ちても分かりません。一覧を変えてログを読み直すには、ビルドせずに`sh test/mruby-master/judge.sh build/mruby-master/test.log STATUS test/mruby-master/known.txt`を実行します。`STATUS`は`build/mruby-master/test.status`の中身です。

結果は`build/mruby-master/summary.md`と終了ステータスに出ます。

| ステータス | 意味 |
|---|---|
| 0 | mrubyとngx_mrubyがビルドでき、テストが通った。または、一覧にあるテストだけが落ちた(件数は`summary.md`に出る) |
| 1 | 一覧に無いテストが落ちた。または、テストの実行が出力で説明できない(nginxのログは`build/mruby-master/tree/build/nginx/logs`) |
| 2 | このmrubyでは、ngx_mrubyかnginxがビルドできない |
| 3 | mrubyがビルドできない |
| 4 | ビルドの前に止まった(mrubyかnginxの取得、チェックアウトのコピー) |

失敗の原因がチェックアウトの側の変更のこともあります。同じコミットで`sh test.sh`を実行すると区別できます。`MRUBY_REF`にはブランチ、タグ、省略しないコミットIDを指定できるので、失敗が始まるmrubyのコミットを探せます。macOSでは、チェックアウトの一番上から、Linuxのコンテナで実行します。

```console
$ docker run --rm --init -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev python3-pip >/dev/null && sh test/mruby-master/run.sh'
```

### CIでの実行

`.github/workflows/mruby-master.yml`は、`ubuntu-22.04`とディストリビューションのOpenSSLで、`next`に対してこのスクリプトを実行します。必要なときに、「Run workflow」で手で始めます(`gh workflow run mruby-master.yml --ref next`)。[プロポーザルの点検](#プロポーザルの点検)と同じく、どのブランチから実行してもジョブは`next`をチェックアウトします。ファイルは両方のブランチで同じで、ジョブを変えるときは両方を変えます。スクリプトを流すステップには、ジョブより短い時間の上限があります。実行が止まらなくなっても、ジョブのサマリーを書き、ログを保存するためです。`src/vm.c`のパッチが当たらなかったときは、実行にwarningのアノテーションが付きます。セルは1つで、sanitizerもvalgrindも使わない静的モジュールの実行です。`test.yml`の実行との違いをmrubyだけにするためです。PRでは動かず、`ci-ok`もこのジョブを必要としません。

失敗すると、ジョブのサマリーにmrubyのコミットと上の表の結果が出て、errorのアノテーションでも同じ内容が出ます。アーティファクト`mruby-master`には、サマリー、テストの出力、nginxのログが入ります。このジョブは、その日のmruby/mrubyのコードを、リポジトリを読むことだけができるトークンで実行し、チェックアウトに資格情報を残さず、キャッシュも使いません。

<a id="テストで使うllmのモックのupstream"></a>

## LLMのモックをテストで使う

`test/soak/mock_llm.rb`は、HTTP/1.1のサーバです。`POST /v1/messages`にはAnthropic Messages APIと同じように答え、`POST /v1/responses`にはOpenAI Responses APIと同じように答えます。動かすにはCRuby 3.0以降が要ります。エージェントプロキシは、LLMのAPIの前に置いた、ngx_mrubyを入れたnginxです。このモックは、次の場所で、エージェントプロキシのupstreamの代わりを務めます。

- メモリのソークテストの`agent_*`のシナリオと、性能の比較の`proxy_*`、`responses_stream_plain_*`、`auth`、`route_json_*`、`json_read_*`、`peer_hook_*`、`first_byte_*`のシナリオ：ソークテストと性能の比較は、シナリオごとに、モックを別のプロセスとして、ポートのベース+2で起動します。ポートは12362と12372です。オプションはシナリオのもので、`test/soak/scenarios.rb`の`mock`にあります。
- ケースの`test/t/cases/agent_proxy.rb`：そのヘルパーの`test/t/cases/_agent_proxy_client.rb`は、リクエストを送る間、モックを自分のプロセスの中で12372と12373で動かします。ケースは、現在のビルドで動くエージェントプロキシのレシピを、`test/conf/conf.d/60-agent-proxy.conf`のサーバで確かめます。このサーバのポートは18132です。レシピは5つあります。1つ目はserver rewriteハンドラで、既知でないクライアントのキーを401で拒否し、serverのレベルの`error_page`がJSONのボディを付けます。そのリクエストはupstreamに届きません。2つ目はaccessハンドラで、JSONのボディの`model`で2つのupstreamブロックの1つを選び、クライアントの認証情報を差し替えます。3つ目は、クライアントのキーごとの`limit_conn`です。拒否は、`limit_conn_status 460`と`error_page`を通して、`retry-after`の付いたJSONの429になります。クライアントがストリームを閉じた後は、スロットがまた空きます。4つ目は、upstreamの529を変えずにクライアントへ渡すことです。5つ目は、`$upstream_status`を読むlogハンドラです。同じレシピは、`location = /v1/responses`でも、Responses APIのリクエストで動きます。そこでは、プロキシ自身が返す401と429のボディはResponses APIのエラーの形式を使い、upstreamのエラーは503と429です。ケースは、50個のデルタのストリームが1バイトも違わずに届くことも確かめます。確かめるストリームは、Messages APIのストリーム1つと、ストリームを終えるイベントの種類ごとのResponses APIのストリーム1つずつです。
- ケースの`test/t/cases/home_gateway.rb`：このケースは、`test/conf/conf.d/165-home-gateway.conf`のゲートウェイの後ろの2つのモデルAPIとして、モックを自分のプロセスの中で12372と12373に1つずつ動かします。このゲートウェイのポートは18247です。

```console
$ ruby test/soak/mock_llm.rb --port 12362 --events 50 --hold-after 10
```

| オプション | デフォルト | 意味 |
|---|---|---|
| `--port PORT` | 必須 | `127.0.0.1:PORT`で待ち受ける。ポートを増やすには、このオプションを繰り返す。どのポートも同じように答える |
| `--events N` | 50 | ストリームが持つ、テキストのデルタのイベントの数。Messages APIでは`content_block_delta`、Responses APIでは`response.output_text.delta` |
| `--delta-text TEXT` | `hello ` | テキストのデルタの各イベントが運ぶテキストの内容 |
| `--hold-after K` | 無効 | ストリームの最初のK個のイベントを書き、その後は相手が接続を閉じるまで何も書かずに待つ |
| `--reset-after K` | 無効 | ストリームの最初のK個のイベントを書き、その後に接続をRSTでリセットする |
| `--status CODE` | 無効 | すべてのリクエストに、イベントより前に、このステータスで答える。ボディには、そのAPIの形式のエラーを入れる。`/v1/messages`ではAnthropicのエラーで、529には`overloaded_error`、503には`api_error`。`/v1/responses`ではOpenAIのエラーで、429には`rate_limit_error`、503には`service_unavailable_error`、ほかの4xxには`invalid_request_error`、ほかの5xxには`server_error` |
| `--delay-ms MS` | 0 | 2つのイベントの間にMSミリ秒ずつ待つ |
| `--silent` | 無効 | すべてのリクエストを読み、相手が接続を閉じるまで何も書かない |
| `--one-write` | 無効 | ステータス行とヘッダと、ストリームの全体を、1回のwriteで書く |
| `--terminal NAME` | `completed` | Responses APIのストリームを終えるイベント。`completed`、`incomplete`、`failed`のどれか |

リクエストは、ヘッダで、そのリクエストだけのオプションを上書きできます。ヘッダは、`x-mock-events`、`x-mock-hold-after`、`x-mock-reset-after`、`x-mock-status`、`x-mock-delay-ms`と、`x-mock-terminal`です。前の5つの値は0以上の数で、`x-mock-terminal`の値は`completed`、`incomplete`、`failed`のどれかです。`x-mock-hold-after`、`x-mock-reset-after`、`x-mock-status`は`off`も受け付けます。`off`は、それぞれ`--hold-after`、`--reset-after`、`--status`の動作を無効にします。`x-mock-events`と`x-mock-delay-ms`は`off`を受け付けません。それ以外の値には、そのヘッダの名前を書いた400で答えます。エラーは`invalid_request_error`です。nginxは、設定がヘッダを落とすとき以外は、これらのヘッダを転送します。

ほかの4つのヘッダは、レスポンスの使用量とエンコーディングを変えます。これらのヘッダが無いときのレスポンスは、下に書くとおりです。`x-mock-cache-write`、`x-mock-cache-write-long`、`x-mock-cache-read`は、使用量にプロンプトキャッシュのトークンを加えます。値は0以上の数で、`x-mock-cache-write`はキャッシュへ書き込んだすべてのトークン、`x-mock-cache-write-long`はそのうち長い保持期間で書き込んだトークン、`x-mock-cache-read`はキャッシュから読んだトークンです。`x-mock-cache-write-long`は`x-mock-cache-write`以下にします。Messages APIでは、`message_start`、`message_delta`、ストリームでないレスポンスに、`input_tokens`とは別に`cache_creation_input_tokens`と`cache_read_input_tokens`が入ります。`x-mock-cache-write-long`があると、`message_start`とストリームでないレスポンスに、`ephemeral_5m_input_tokens`と`ephemeral_1h_input_tokens`を持つ`cache_creation`も入ります。Responses APIでは、これらのトークンを`input_tokens`に含め、`input_tokens_details`に`cached_tokens`と`cache_write_tokens`を入れます。`x-mock-cache-write-long`があると、`ttl_30m_tokens`と`ttl_12h_tokens`を持つ`cache_write_tokens_details`も入ります。`x-mock-gzip: on`は、リクエストの`Accept-Encoding`にgzipがあるときに、答えをgzipで圧縮します。ストリームは、イベントごとにフラッシュする1つのgzipのストリームです。モックは、イベントごとに1つのチャンクで送ります。ストリームでないレスポンスは、`Content-Length`を付けた1つのブロックにします。エラーのレスポンスは圧縮しません。`x-mock-gzip`を付けたリクエストへのレスポンスには、`x-mock-content-encoding: gzip`か`identity`が付きます。`x-mock-gzip: always`は、`Accept-Encoding`の無いリクエストへの答えも圧縮します。不正な値と、`x-mock-cache-write`より大きい`x-mock-cache-write-long`には、モックはそのヘッダの名前を書いた400を返します。

Messages APIのリクエストに`safeguards`があると、レスポンスに`safeguard_results`が入ります。ストリームでは`message_delta`に、ストリームでないレスポンスでは最上位に入ります。この場所は、[Claude Codeのゲートウェイの互換性のガイド](https://code.claude.com/docs/en/llm-gateway-protocol)に書かれています。2つの欄の中身は、このガイドにはありません。モックは`safeguard_results`に、届いたリクエストのボディのSHA-256と`anthropic-beta`の値、そして、プロキシがJSONを読んで書き直すと形が変わる値を入れます。

次の2つのヘッダは、ストリームでないレスポンスだけを変えます。値は0以上の数です。`x-mock-text-bytes: N`は、テキストの長さをNバイトにします。`x-mock-hold-bytes: N`は、ヘッダとボディの最初のNバイトを書いた後、相手が接続を閉じるまで待ちます。0のときは何も書かずに待ちます。このリクエストも、`held`と`held_closed`に数えます。

`ruby test/soak/mock_llm_test.rb`は、これらの決まりと下に書く答えを、自分のプロセスの中のモックで確かめます。nginxは使わず、約1秒で終わります。`test/soak/run.sh`は、ソークテストの前に、これを実行します。

`POST /v1/messages`への答え方は次のとおりです。

- `"stream": true`を持つJSONのボディ：200で、`text/event-stream`とchunkedで答えます。イベントは、`usage`を持つ`message_start`、`content_block_start`、テキストを持つN個の`content_block_delta`、`content_block_stop`、`usage`を持つ`message_delta`、`message_stop`で、合わせてN + 5個です。
- それ以外のJSONのオブジェクト：メッセージをJSONにして、`Content-Length`を付けた200のレスポンスで答えます。

`POST /v1/responses`には、[openai/openai-openapi](https://github.com/openai/openai-openapi)の`openapi.yaml`にあるイベントの型とフィールドで答えます。読んだのはコミット`33248a6`のファイルで、日付は2026年10月19日です。

- `"stream": true`を持つJSONのボディ：200で、`text/event-stream`とchunkedで答えます。各イベントには、型を書いた`event:`の行と、`data:`の行があります。`data:`の行のJSONは、同じ`type`と、0から数える`sequence_number`を持ちます。イベントは、まず`response.created`と`response.in_progress`です。この2つは、ステータスが`in_progress`で`usage`がnullの`Response`オブジェクトを持ちます。続いて、`response.output_item.added`、`response.content_part.added`、テキストを持つN個の`response.output_text.delta`が来ます。ストリームを終えるイベントが`completed`か`incomplete`なら、その後に`response.output_text.done`、`response.content_part.done`、`response.output_item.done`と、`response.completed`か`response.incomplete`が続きます。この最後のイベントは、出力のテキストと`usage`を含む`Response`オブジェクトの全体を持ちます。`usage`のフィールドは、`input_tokens`、`input_tokens_details`、`output_tokens`、`output_tokens_details`、`total_tokens`です。イベントは合わせてN + 8個です。`failed`なら、デルタの後に`response.failed`が続きます。このイベントは、ステータスが`failed`で、`error`を持ち、`usage`がnullです。イベントは合わせてN + 5個です。
- それ以外のJSONのオブジェクト：`Response`オブジェクトをJSONにして200で答えます。ステータスは`completed`で、`Content-Length`を付けます。

どちらのパスでも、`--one-write`が無ければ、各イベントは1回のwriteで書く1つのチャンクです。ステータス行とヘッダは最初のイベントと一緒に書き、最後のチャンクは最後のイベントと一緒に書きます。JSONのオブジェクトでないボディには400で答え、レスポンスのボディには、そのAPIのエラーの形式で`invalid_request_error`を入れます。ほかのパスには、Anthropicの形式の404で答えます。`GET /_mock/stats`には、カウンタをJSONにして答えます。カウンタは下にあります。

答えは、リクエストとオプションだけで決まります。モデルは、リクエストの`model`です。`input_tokens`は、リクエストのボディのバイト数を4で割り、切り上げた数です。`output_tokens`はNで、ストリームを使わない答えでは6です。`Response`のidと時刻は固定です。`--delay-ms`のほかにsleepはありません。ドライバとケースは、同じコードで期待するレスポンスを計算し、1バイトずつ比べます。そのコードは`MockLLM.stream_body`と`MockLLM.answer_body`です。レスポンスには、答えたポートを示す`x-mock-port`も付きます。リクエストに認証情報のヘッダがあったときは、届いた値を`x-mock-authorization`と`x-mock-x-api-key`に入れて返します。そのため、テストは、プロキシがモックへどの認証情報を送ったのかを、確かめられます。

モックは、アイドルのkeep-aliveの接続を自分から閉じません。モックが接続を閉じるのは、リクエストに`Connection: close`があるとき、相手が接続を閉じたとき、`--hold-after`、`--reset-after`、`--silent`のときだけです。`Connection: close`を持つリクエストには、答えにも`Connection: close`を付けます。`GET /_mock/stats`のカウンタは次のとおりです。

| カウンタ | 意味 |
|---|---|
| `connections_open` | いま開いている接続の数。尋ねている接続は数えない |
| `connections` | 受け付けた接続の数 |
| `requests` | 読んだ`POST /v1/messages`と`POST /v1/responses`のリクエストの数 |
| `completed` | 最後まで書いた答えの数。エラーのステータスで答えたものも含む |
| `held` | いま`--hold-after`か`--silent`で待たせているリクエストの数 |
| `held_closed` | `--hold-after`か`--silent`で待っている間に、相手が接続を閉じたリクエストの数 |
| `reset` | `--reset-after`でリセットした接続数 |
| `write_failed` | 相手が接続を閉じていたために、途中で切れた答えの数 |

## 署名の検証とテストベクトル

`test/signature/vectors.rb`は、公開されているテストベクトルを[Nginx::Signature](../../class_and_method/README.md#nginxsignature-module)に渡します。使うのは、RFC 7515(JWS)とRFC 8037(Ed25519)の例と、[Wycheproof](https://github.com/C2SP/wycheproof)の8つのファイルです。Wycheproofは、よく知られた誤りを含む署名と鍵を集めたものです。このスクリプトは、nginxを使わず、ngx_mrubyのビルドが作る`mruby`コマンドでgemを動かします。

```console
$ sh test.sh                          # or any build of this checkout
$ ruby test/signature/vectors.rb      # CRuby 3.0 or later
```

スクリプトは、バージョンを固定した10個のファイルをダウンロードし、SHA-256をスクリプトに書いた値と比べます。その後、受け付けたケースと拒否したケースの数を、ファイルごとに出力します。公開されている結果と違うケースがあれば、1で終わります。ただし、スクリプトの表`DIFFERENT`にあるケースは除きます。表には、ケースごとに理由を書いています。空のペイロードを持つJWSはJWTではないこと、鍵の`alg`がトークンの`alg`と違うかアルゴリズムの名前ではないこと、gemがROCAの弱さを持つRSAの鍵を調べないことの3つです。サイトにつながらないときは、`skipped`と出力して0で終わります。`SIGNATURE_VECTORS_DIR=DIR`を設定すると、ダウンロードせずに`DIR`のファイルを読みます。

公開されている結果とそのまま比べないケースが2種類あります。1つは、公開の結果が`valid`のケースのうち、HMACの鍵を使う14件です。gemにはHMACが無いので、スクリプトは拒否を正解とします。もう1つは、公開の結果が`acceptable`の30件です。`acceptable`は、受け付けるかどうかを実装に任せる、という意味です。このうち8件は、位数の小さい点をEd25519の公開鍵にしたものです。`Keys`はこの鍵を外すので、拒否を正解とします。残りの22件は、結果を比べません。内訳は、小さい位数の成分が混ざったEd25519の鍵の21件と、`DigestInfo`にNULLが無いRSAの署名の1件です。スクリプトは、比べなかった件数も出力します。

`test.sh`とCIは、このスクリプトを実行しません。スイートのケースは、外のサイトを必要としないようにしているからです。テストベクトルは鍵とトークンを含むので、リポジトリには置きません。`mrbgems/signature/`を変えた後に、このスクリプトを実行してください。サニタイザを付けたビルドの`mruby`でも実行し、結果をプルリクエストに書いてください。

## 署名の検証とランダムな入力

`test/signature/random_inputs.rb`は、信頼できないテキストを読むgemの2つの処理(`mrbgems/signature/src/text.c`)を確かめます。base64urlのデコードと、JSONのテキストの検査です。入力は、ランダムなバイト列と、正しいテキストを途中で切ったものや数か所を変えたものです。スクリプトは、mrubyとnginxを使わず、このCのファイルをAddressSanitizerとUndefinedBehaviorSanitizerを付けてコンパイルします。そして、それぞれの答えを、RFCを基にRubyで書いた読み取りの処理の答えと比べます。このRubyの処理は、gemとコードを共有しません。

```console
$ ruby test/signature/random_inputs.rb              # 200000 inputs, another seed each time
$ ruby test/signature/random_inputs.rb 3000000 7    # the number of inputs and the seed
```

答えが違うか、サニタイザが何かを報告すると、1で終わります。スクリプトはシードを出力し、同じシードを渡すと同じ入力をもう一度作ります。`CC`でコンパイラを指定できます。`test.sh`とCIは、このスクリプトを実行しません。`text.c`を変えた後に実行してください。

## メモリのソークテスト

nginxのワーカーは、何日もリクエストを処理し続けます。終わったリクエストがワーカーに何かを残すと、それはワーカーが動いている間ずっと積み上がります。残るものには、GCのルート、生きているmrubyのオブジェクト、タイマー、ファイルディスクリプタ、接続、ヒープのメモリがあります。ソークテストは、シナリオごとに1つのlocationへ多数のリクエストを送り、これらのどれも増えないことを確かめます。`test/ci/changes.sh`が`soak`を`true`にするときは、作者がPRをreadyにする前に、このテストを手元で流します。流し方は[実行する](#実行する)にあります。CIの`soak`ジョブは、同じテストをx86-64のrunnerでもう一度流します。

### 何を測るか

`test/soak/soak.rb`は、シナリオごとにnginxを起動します。設定は`master_process on`で、ワーカーは1つです。`soak.rb`は、まず1つのレスポンスを確かめ、`SOAK_WARMUP`個のリクエストを送ります。続いて、`SOAK_N`個のリクエストを、`SOAK_WINDOWS`個のウィンドウに分けて送ります。デフォルトは6つで、1つのウィンドウは`SOAK_N / 6`個です。サンプルは、ウォームアップの後と各ウィンドウの後に1回ずつ取り、デフォルトでは合わせて7回です。各サンプルの前に、`soak.rb`は自分の接続をすべて閉じます。そして、`stub_status`が示す開いた接続が、サンプルを求める接続だけになるまで待ちます。待つのは最大5秒です。サンプルは次のカラムからなります。

| カラム | 取得元 | 合格の条件 |
|---|---|---|
| `gc_live` | `Nginx::Debug.gc`の後に読んだ`Nginx::Debug.stats`。このメソッドの説明は下の「ソークのビルドと`Nginx::Debug`」の節に書いてある | どのサンプルでも同じ |
| `gc_root` | `gc_live`と同じ | どのサンプルでも同じ |
| `fibers` | `gc_root`と同じHashの`gc_root_fibers` | どのサンプルでも同じ |
| `arena` | `gc_root`と同じHashの`gc_arena_idx` | どのサンプルでも同じ |
| `timers` | 同じHashの`timers` | すべてのサンプルで0 |
| `fd` | `/proc/<worker>/fd`のエントリーの数 | `fd`から`up`を引いた値が、すべてのサンプルで同じ |
| `up` | モックのLLMの`connections_open`。モックを使わないシナリオでは、常に0 | `SOAK_CONCURRENCY`以下。`abort`と`cut`のシナリオと`agent_first_byte`では、いつも0になる |
| `active` | `stub_status`の`Active connections` | すべてのサンプルで1 |
| `rss_step` | `/proc/<worker>/status`にある`VmRSS` | 最後のサンプルとその前のサンプルの差が、`SOAK_RSS_STEP_KB`を超えないこと |
| `rss_total` | `rss_step`と同じ | 最後のサンプルと最初のサンプルの差が、`SOAK_RSS_TOTAL_KB`を超えないこと |
| `pss_slope` | `/proc/<worker>/smaps_rollup`にある`Pss` | すべてのサンプルに最小二乗法で引いた直線の傾きが、リクエストあたり`SOAK_SLOPE_B`バイトを超えないこと。`stream_sleep`ではセッションあたり |
| `dirty_slope` | `pss_slope`と同じファイルにある`Private_Dirty` | `pss_slope`と同じ |

どのサンプルの時点でも、ワーカーは同じ状態にあります。それより前に送ったリクエストはすべて終わっていて、動いているリクエストは`/debug/stats`自身だけです。そのため、カウンタの値は、それまでに動いたリクエストの数によって変わりません。

- `gc_live`は、生きているmrubyのオブジェクトの数です。`Nginx::Debug.gc`は最初にフルGCを実行するので、終わったリクエストのオブジェクトは既に解放されています。
- `gc_root`は、ngx_mrubyがGCから守っているオブジェクトの数で、`fibers`はそのうちのfiberの数です。数えるのは、各mrb_stateのholderと、holderに入れたオブジェクトです。holderはmrb_stateを開くときに1回だけ登録し、その実装は`src/http/ngx_http_mruby_gc_roots.h`にあります。各ディレクティブのコンパイルしたコードは、mrb_stateを閉じるまで、holderのスロットに残ります。`cache`を付けないハンドラのファイルは、実行ごとのコードを同じスロットに入れます（`src/common/ngx_mruby_code.h`）。ハンドラは、始まるときにholderへfiberを入れ、終わるときにそのスロットを空けます。そのため、サンプルに残るのは、holder、コンパイルしたコード、`/debug/stats`のfiberです。ngx_mrubyは自分の呼び出しを数えるので、このチェックは、mrubyがGCのルートをどう持つかに左右されません。数え方は、下の「ソークのビルドと`Nginx::Debug`」にあります。
- `arena`は、`/debug/stats`が動いている間のmrubyのGCアリーナの深さです。アリーナを保存するコードパスは、どれもアリーナを元に戻します。
- `timers`は、`Nginx::Async.sleep`のタイマーのうち、発火も削除もされていないものの数です。待っているリクエストが無いので、この数は0です。
- `fd`は、`/debug/stats`の接続が閉じた後に読みます。そのため、`fd`が数えるのは、listenしているソケット、ログのファイル、nginx自身のディスクリプタです。`active`は`/status`のリクエストから読みます。その時点で開いている接続は、このリクエストの接続だけです。リクエストがソケットやファイルを開いたままにすると、1つにつき、これらの値が1増えます。
- `up`は、モックのLLMで開いている接続の数です。nginxのupstreamは、これらの接続を次のリクエストのために保ちます。その数は、それまでで最も混んだ時点で同時に使われていたupstreamの接続の数です。そのため、後のウィンドウがたまたまそれより混むと、`up`は1増えることがあります。また、これらの接続は、それぞれ`fd`にも数えられます。そこでソークテストは、サンプルの間で`fd`から`up`を引いた値を比べ、`up`の上限をクライアントの接続の数で押さえます。`abort`と`cut`のシナリオでは正常に終わるレスポンスが無く、`agent_first_byte`ではモックがどのリクエストにも応答しないので、nginxはモックとの接続を保ちません。ソークテストは`up`が0になるまで最大5秒待ち、0にならなければそのサンプルを失敗にします。

`VmRSS`は正確な値ではないので、ソークテストは比べずに上限で押さえます。ソークのビルドは、各サンプルの前のフルGCで`malloc_trim(0)`を呼びます。この関数は、Cのヒープの空きページを返します。説明は下の節にあります。この呼び出しが無いと、正しいビルドでも、サンプルの間でVmRSSが増える向きにも減る向きにも最大で約1 MB動きました。どれだけ動くかは、アロケータがたまたまどこに空きメモリを残したかによって決まりました。

`VmRSS`には、ワーカーがマスターと共有するページも入ります。nginxやライブラリのコードのページがその例で、ワーカーがそのコードを初めて実行したときにワーカーのメモリに入ります。正しいビルドでも、多くのシナリオで、`VmRSS`がどこか1つのウィンドウで1回だけ108から136 kB増えました。一方、`Private_Dirty`がサンプルの間で増えたのは、最大で32 kBでした。`/proc/<worker>/smaps_rollup`からは、次の2つの値を取ります。

- `Pss`は、各ページを、そのページをマップしているプロセスの数で割って数えます。ワーカーとマスターだけがマップしているページは半分として数え、ほかのプロセスもマップしている共有ライブラリのページは、それより小さく数えます。
- `Private_Dirty`は、ワーカーだけがマップしていて、ワーカーが書き込んだページを数えます。Cのヒープとmrubyのヒープはここに入ります。リクエストが確保したまま残したメモリは、この値を増やします。ワーカーが読み込んだファイルのページは、この値を増やしません。

ソークテストは、この2つの値のそれぞれについて、ウォームアップの後に送ったリクエストの数をxとして、サンプルに最小二乗法で直線を引きます。そして、その傾きをリクエストあたりのバイト数で確かめます。傾きはすべてのサンプルを使うので、リークは一定の増加として表れます。一方、1回だけの増加が傾きに与える影響は小さくなります。デフォルトの`SOAK_N`と`SOAK_WINDOWS`では、1回だけ100 kB増えたとき、傾きに加わるのはリクエストあたり最大で約6.6バイトです。最大になるのは、6つのウィンドウのうち3つ目か4つ目で増えたときで、ほかのウィンドウではそれより小さくなります。`VmRSS`、`Pss`、`Private_Dirty`のサンプルごとの値は、結果のテーブルの上に出すメモリのテーブルにあります。

ソークテストが`smaps_rollup`を読めるのは、カーネルがこのファイルを提供していて、ソークテストのプロセスに読む権限があるときだけです。このファイルがあるのは、Linux 4.14以降です。ソークテストをrootで実行すると、nginxはワーカーを`nobody`で動かします。rootがそのワーカーの`smaps_rollup`を読むには`CAP_SYS_PTRACE`が要り、この権限の無いコンテナでは`EACCES`になります。読めないとき、ソークテストは`Pss`と`Private_Dirty`を`-`として記録し、そのことをメモリのテーブルの下に1行で出し、ほかの値はこれまでどおり確かめます。CIの`soak`ジョブは`SOAK_REQUIRE_SMAPS_ROLLUP=1`を設定するので、読めないシナリオは失敗します。このジョブはランナーのユーザーで動き、nginxはワーカーを同じユーザーのまま動かすので、ファイルを読めます。

`test/soak/nginx.conf`のシナリオは、`Nginx::Debug`自身も1回確かめます。確かめるのは、最初のレスポンスの後、ウォームアップの前です。シナリオは`/debug/check`にリクエストを送ります。そのコードは、まず`Nginx::Debug.gc`を実行し、`Nginx::Debug.stats`を読みます。次に、1000回のループの各回で、どこからも参照されないStringを2つ作ります。最後に、2回目の`Nginx::Debug.gc`の前と後に、`gc_live`をもう一度読みます。シナリオは、次のすべてが成り立たないと失敗します。

- `Nginx::Debug.stats`が、下の「ソークのビルドと`Nginx::Debug`」が挙げるキーを持ち、値がすべてIntegerであること。`gc_root_mruby`と`gc_root_fibers_mruby`は、両方あるか、両方無いかのどちらかであること
- `Nginx::Debug.gc`が`nil`を必ず返すこと
- Stringを作ると、`gc_live`が1000以上増えること
- 2回目のフルGCで`gc_live`が1000以上減り、最初に読んだ値に10を足した値以下になること

コードは、`GC.disable`と`GC.enable`の間でStringを作ります。フルGCの後でも、生きているオブジェクトは約1000個あります。そのため、こうしないと、mrubyのインクリメンタルGCがループの途中で始まります。そうすると、2回目に読む前に、Stringの大部分が解放されます。このチェックが無いと、キーが欠けた`Nginx::Debug.stats`や、何も解放しない`Nginx::Debug.gc`でも、すべてのサンプルが同じ値になり、ソークテストは通ってしまいます。

シナリオは、次のどれかが起きたときにも失敗します。

- レスポンスが期待どおりでないとき
- `SIGQUIT`を受けてから30秒以内にnginxが終了しないとき
- nginxの`error.log`かstderrに、`open socket`、`[error]`、`[alert]`、`[crit]`、`[emerg]`、`runtime error:`、`Sanitizer`のどれかが含まれるとき

ngx_mrubyは、ハンドラで発生した例外を`error`のレベルでログに書きます。また、`disconnect`のクライアントは最初のレスポンスしか読みません。そのため、そのクライアントの後のリクエストで起きた例外は、ログにだけ現れます。シナリオは、nginxが意図して`error`のレベルで書く行を挙げられます。挙げる場所は`test/soak/scenarios.rb`の`allowed_log`で、挙げた行はチェックの前に除かれます。どれかのシナリオが1つでも失敗すると、終了ステータスは1になります。

デフォルトのシナリオは次のとおりです。`shared_dict`は`test/soak/nginx.dict.conf`の1つのlocationで、ほかは`test/soak/nginx.conf`の1つのlocationです。

| シナリオ | ハンドラ | クライアント |
|---|---|---|
| `hello` | `Nginx.rputs` | keep-alive |
| `headers` | リクエストヘッダを3つ読み、レスポンスヘッダを2つ設定する | keep-alive |
| `var` | `Nginx::Var`で変数を2つ読み、1つを設定する | keep-alive |
| `filter` | `mruby_output_body_filter_code`が、`return 200`のボディを書き換える | keep-alive |
| `sleep` | `Nginx::Async.sleep 1`の後、レスポンスのボディを出力する | keep-alive |
| `sub_request` | `Nginx::Async::HTTP.sub_request`で、あるlocationにサブリクエストを送る。そのlocationは、2つ目のserverの静的なlocationへプロキシする。2つ目のserverのポートは、ベースのポートに1を足した番号を使う | keep-alive |
| `file` | スクリプトのファイルを指定し、`cache`を付けた`mruby_content_handler` | keep-alive |
| `disconnect` | `Nginx::Async.sleep 50`の後、レスポンスのボディを出力する | 接続ごとに1つのリクエストを送り、レスポンスを読まずに、その接続をすぐ閉じる |
| `shared_dict` | どのリクエストもまだ使っていないキーに、0.02秒のTTLを付けて`incr`と`set`を呼ぶ。`get`、`delete`、`keys`と、例外を出す`incr`も呼ぶ。`evict`の無いゾーンの`size`が2000より小さいかどうかを、レスポンスのボディに出す | keep-alive |

加えて、エージェントプロキシのシナリオが5つあります。どれも、モックのLLMの前に置いた`test/soak/nginx.agent.conf`の`/v1/route`、`/v1/responses/route`、`/v1/json_read_file`のどれかを使います。説明は下の「エージェントプロキシのシナリオ」にあります。

| シナリオ | モック | クライアント |
|---|---|---|
| `agent_stream` | 50個の`content_block_delta`のイベントを持つストリーム。イベントは全部で55個 | keep-alive。すべてのストリームが1バイトも違わないことを比べる |
| `agent_client_abort` | 10個のイベントを書き、nginxがその接続を閉じるまでストリームの送信を止めておく | 接続ごとに1つのリクエスト。レスポンスのヘッダと最初の3つのイベントを読み、それを確かめてから、接続を閉じる |
| `agent_upstream_reset` | 10個のイベントを書き、その接続をリセットする | 接続ごとに1つのリクエスト。EOFまで読み、ボディがちょうど10個のイベントで、chunkedのボディの終わりが無いことを確かめる |
| `agent_responses_stream` | 50個の`response.output_text.delta`のイベントと`response.completed`を持つ、Responsesのストリーム。イベントは全部で58個。`/v1/responses/route`を通して中継する | keep-alive。すべてのストリームが1バイトも違わないことを比べる |
| `agent_json_read_file` | `/v1/json_read_file`を通したメッセージ。`"model"`を最後に置いた64 KBのボディは一時ファイルに入り、accessハンドラが`Nginx::Request#body_json`でそこから3つの値を読む。`proxy_pass`は、そのファイルからボディを送る | keep-alive。すべてのレスポンスが1バイトも違わないことを比べる |

このほかに、`test/soak/nginx.first_byte.conf`の`/given_up`を使うシナリオが1つあります。ディレクティブを知らないnginxはこのテンプレートで起動できないので、ほかのシナリオとテンプレートを分けています。

| シナリオ | モック | クライアント |
|---|---|---|
| `agent_first_byte` | `--silent`。どのリクエストにも応答しない。`mruby_upstream_first_byte_timeout 10ms`がモックへの試行を打ち切り、`proxy_next_upstream timeout`がリクエストをupstreamブロックの次のサーバーへ送る。次のサーバーは同じnginxのserverで、ヘッダを送ってからレスポンスを終えるまでに、10msより長い15msかかる | keep-alive。すべてのレスポンスが1バイトも違わないことを比べる |

このほかに、`test/soak/nginx.event.conf`の`/v1/responses/events`と`/v1/responses/oversize`を使うシナリオが2つあります。同じ理由で、このテンプレートも独立しています(下の「性能の比較に入れたSSEのイベントフィルタのシナリオ」を参照してください)。

| シナリオ | モック | クライアント |
|---|---|---|
| `agent_event_filter` | 50個の`response.output_text.delta`のイベントと`response.completed`から成るResponses APIのストリーム(58イベント)。イベントフィルタが`response.created`と`response.completed`について`agent_event_usage.rb`を実行し、ハンドラは`Nginx::Filter::Event#json`でusageを読む | keep-alive。すべてのストリームが1バイトも違わないことを比べる |
| `agent_event_oversize` | 同じストリームを、`max_size=1k`のフィルタに通す。`response.completed`のデータはこれより大きいので、Rubyを通らずにクライアントへ届く。nginxはこのイベントについて`info`の行を書くが、ソークのエラーログのレベルは`warn`なので、この行は残らない | keep-alive。すべてのストリームが1バイトも違わないことを比べる |

このほかに、`test/soak/nginx.event_change.conf`の`/v1/finish`と`/v1/finish_slow`を使うシナリオが2つあります。イベントフィルタが`change`を知らないnginxはこのテンプレートで起動できないので、このテンプレートも独立しています。

| シナリオ | モック | クライアント |
|---|---|---|
| `agent_event_change` | Messages APIのストリーム。モックは、最初の30イベントを書いた後、ストリームを止めておく。`change`を付けたイベントフィルタが、`content_block_delta`ごとに`agent_event_finish.rb`を実行する。ハンドラは19個のデータを置き換え、20個目で、最後の3つのイベントを送ってレスポンスを終える(`Nginx::Filter::Event#finish`)。nginxはモックとの接続を閉じる | keep-alive。すべてのストリームが1バイトも違わないことを比べる |
| `agent_event_change_slow` | 同じ処理を、`sendfile_max_chunk 512`のlocationで行う。nginxはイベントループの1回に512バイトずつ書くので、レスポンスが終わるときに、出力がフィルタに残っている | keep-alive。すべてのストリームが1バイトも違わないことを比べる |

このほかに、`test/soak/nginx.body_reader.conf`の`/v1/read`を使うシナリオが1つあります。`mruby_output_body_reader`を知らないnginxはこのテンプレートで起動できず、このディレクティブはhttpブロックのすべてのレスポンスにフィルタを入れるので、このテンプレートも独立しています。下の「性能の比較に入れたレスポンスボディの読み取りのシナリオ」を参照してください。

| シナリオ | モック | クライアント |
|---|---|---|
| `agent_body_reader` | `proxy_plain_2k`と同じ2 KBのリクエストボディに対し、229バイトのJSONのレスポンスを`Content-Length`付きで返す。`mruby_output_body_reader`がこのボディを保持し、最後のバイトで`agent_body_usage.rb`を実行する。このハンドラは、`Nginx::Filter::Body#json`でusageを読んで2つの変数に入れ、usageが無いときは例外を投げる | keep-alive。すべてのレスポンスが1バイトも違わないことを比べる |

このほかに、`test/soak/nginx.reference.conf`の`/v1/messages`を使うシナリオが1つあります。このテンプレートは、`examples/agent-proxy/`のリファレンス実装のエージェントプロキシを動かします(下の「性能の比較に入れたリファレンス実装のエージェントプロキシのシナリオ」)。

| シナリオ | モック | クライアント |
|---|---|---|
| `reference_stream_50` | 例のプロバイダa。`"model": "mock-claude-large"`の2 KBのボディに、50個の`content_block_delta`のイベント(55のイベント)から成るMessages APIのストリームを返す | keep-alive。キーは`local-key-team`。すべてのストリームがモックの出力と1バイトも違わないことと、プロバイダaの認証情報がモックに届いたことを確かめる |

keep-aliveのクライアントは、`SOAK_CONCURRENCY`個の接続です。各接続は、レスポンスを読んでから次のリクエストを送ります。`soak.rb`は、すべてのレスポンスを確かめます。`disconnect`のクライアントは、スレッドごとに、100 msごとに16個のリクエストをまとめて送ります。こうすると、同時に開いているリクエストの数が、どのウィンドウでも同じになります。`agent_client_abort`のクライアントのモードは`:abort`で、`agent_upstream_reset`のクライアントのモードは`:cut`です。どちらのクライアントも`SOAK_CONCURRENCY`個のスレッドで、各スレッドは接続ごとに1つのリクエストを送り、届いたものを確かめます。

### エージェントプロキシのシナリオ

`test/soak/nginx.agent.conf`は、ソークテストと性能の比較のための、独立した設定です。この設定には、mrubyのフィルタのディレクティブがありません。`http {}`ブロックのどこかにボディフィルタのディレクティブが1つあるとします。すると、そのブロックのすべてのレスポンスに、ngx_mrubyのボディフィルタが入ります。`test/soak/nginx.conf`の`filter`のシナリオでは、そうなっています。その場合、ストリームのようなchunkedのレスポンスは、どれもそのフィルタを通り、そのたびにnoticeのログが出ます。この設定の`error_log`のレベルは`warn`です。プロキシの設定は、エージェントプロキシの設定と同じです。`proxy_buffering off`、`proxy_buffer_size 4k`、`proxy_http_version 1.1`を指定し、クライアントの`Authorization`を、ハンドラが選んだ認証情報に置き換えます。`upstream`ブロックには、`keepalive 32`、`keepalive_requests 1000000`、`keepalive_timeout 1h`を指定します。こうすると、シナリオの間、nginxもモックへのアイドルの接続を閉じません。ハンドラは`test/soak/handlers/`にあります。

- `agent_init.rb`：`mruby_init_worker`のハンドラです。クライアントのキー、認証情報、モデルのテーブルを用意します。
- `agent_auth.rb`：server `auth.agent.test`のserver rewriteハンドラです。`Authorization`か`x-api-key`からクライアントのキーを探し、3つの変数を設定します。キーを探すのに、Hashを合わせて2回引きます。
- `agent_route.rb`：`/v1/route`と`/v1/responses/route`のaccessハンドラで、そのlocationには`mruby_enable_read_request_body on`を指定しています。`JSON.parse(r.body)["model"]`を実行し、Hashを1回引いて、`proxy_pass http://$agent_backend`のための`$agent_backend`の値を設定します。
- `agent_json_read.rb`：`/v1/json_read`のaccessハンドラです。`JSON.parse`の代わりに`r.body_json("model")`を使い、ほかは`agent_route.rb`と同じです。
- `agent_json_read_file.rb`：`/v1/json_read_file`のaccessハンドラです。このlocationは`client_body_buffer_size 16k`なので、64 KBのボディは一時ファイルに入ります。`body_json`で`model`、`max_tokens`、最初のメッセージのroleを読み、その後は`agent_json_read.rb`と同じように振り分けます。

`/v1/plain`、`/v1/route`、`/v1/json_read`、`/v1/json_read_file`は、モックの`/v1/messages`へプロキシします。`/v1/responses/plain`と`/v1/responses/route`は、モックの`/v1/responses`へプロキシします。リクエストのボディは、ちょうど2 KBか64 KBのMessagesのリクエストです。`responses_*`と`agent_responses_*`のシナリオでは、ちょうど2 KBのResponsesのリクエストです。ボディは`MockLLM.request_body`が作り、Responsesのボディには`api: :responses`を渡します。`json_read_last_*`と`agent_json_read_file`のボディは`"model"`をmessagesの後に置き(`model_last: true`)、ほかのボディでは`"model"`が最初のキーです。ストリームのボディには`"stream": true`があります。性能の比較の`json_read_*`のシナリオは、2 KB、64 KB、512 KB、4 MBのMessagesのリクエストを送ります。abortとresetのシナリオには、Responsesに対応するシナリオがありません。nginxは、どちらのAPIのバイトも、同じように中継するからです。

モックを使う各シナリオ(`agent_*`のシナリオと`reference_stream_50`)で、ソークテストはnginxより先にモックを起動します。モックのポートは、ベースのポートに2を足した番号です。最後のサンプルの後、ソークテストはモックのカウンタを確かめます。モックが読んだリクエストは、ソークテストが送ったリクエストとちょうど同じ数でなければなりません。その数は1 + `SOAK_WARMUP` + `SOAK_N`です。また、そのすべてのリクエストが、シナリオが決める終わり方で終わっていなければなりません。keep-aliveのシナリオ(`agent_stream`、`agent_responses_stream`、`agent_json_read_file`、`agent_event_filter`、`agent_event_oversize`、`agent_body_reader`、`reference_stream_50`)では、レスポンスを最後まで書き終えることです。`agent_client_abort`では、nginxが接続を閉じるまでストリームを止めておくか、モックがまだ書いている間に接続が閉じていたことです。`agent_first_byte`、`agent_event_change`、`agent_event_change_slow`では、nginxが接続を閉じるまでリクエストを待たせることです。`agent_upstream_reset`では、接続をリセットすることです。モックが出力したものは`logs/mock.<scenario>.log`に書かれます。

`agent_upstream_reset`は、`error`のレベルの行を2つ許します。どちらも、モックの`/v1/messages`へのupstreamの接続についての行です。1つ目は`recv() failed (104: Connection reset by peer)`です。nginxは、upstreamの接続のエラーを`error`のレベルで、クライアントの接続のエラーを`info`のレベルでログに書きます。2つ目は`upstream prematurely closed connection`です。バッファリングしないモードで、upstreamがレスポンスの途中で接続を閉じると、nginxはこの行を書きます。これまでの実行で現れたのは1つ目だけです。その行の動作の部分は、「while reading upstream」か「while sending to client」でした。`agent_client_abort`は、`warn`以上のレベルでは何もログに書きません。

`agent_first_byte`は、`upstream timed out (110: Connection timed out) while reading response header from upstream`の行を許します。nginxが、リクエストごとに打ち切る試行について書く行です。次のサーバーは同じワーカーのserverなので、nginxがそのサーバーを選んでからヘッダが届くまでに、ワーカーのイベントループが何回か回ります。nginxは、キャッシュした時刻から期限を数えます。その時刻は、サーバーを選んだ時点より前のことがあります。期限を2 msにしていたときは、混んだマシンで次のサーバーへの8回の試行がすべて打ち切られ、リクエストが504になりました(x86-64のランナーで動いた`test.yml`の夜間のrun 49940202964と、linux/arm64の`ubuntu:22.04`のコンテナでの実行)。いまの期限は10 msです。システムがワーカーを動かさない時間に備えて、upstreamブロックには次のサーバーを8回書いてあります。linux/arm64の`ubuntu:22.04`のコンテナで22001個のリクエストを送った実行では(2026-12-20)、次のサーバーへの試行が6回打ち切られ、6回とも同じ1秒の間でした。どのリクエストにもレスポンスが届きました。次のサーバーのレスポンスは、最初の1 KBをすぐに送り、残りを15 ms後に送ります(`limit_rate 64k`)。そのため、ヘッダの後に期限より長くかかります。

### TCPのsleepを測る

`stream_sleep`は、ソークと性能比較の既定のシナリオです。接続ごとに`Nginx::Stream::Async.sleep`で1ms待ち、`stream slept`とEOFを確認します。

通信全体の期限は、ソークでは30秒、callgrindでは120秒です。短い応答、余分な応答、接続のリセットを検出すると失敗します。

ポートの範囲は変わりません。先頭はHTTP制御、次はTCPの測定、その次はstreamのGC制御です。このシナリオはモデルAPIのモックを起動しません。

ソークの`sessions`列は、最初の確認とウォームアップを含むTCPの完了数です。`requests`列はHTTP制御のリクエスト数を表します。ほかのシナリオの`sessions`列は`-`です。

測定前に、GC制御のセッションが250ms待つ間のカウンターを確認します。`stream_timers`と`stream_fibers`が1になり、応答が終わると0に戻る必要があります。値の欠落、負数、整数以外の値も失敗です。

各メモリサンプルの前に、同じstream VMで`GC.start`を実行します。`stream gc complete`とEOFを確認し、両カウンターが0に戻ってから記録します。HTTPのシナリオでも、両方の列を表示します。

HTTPとstreamは別のmruby状態を持ちます。HTTP側の`Nginx::Debug.gc`はstream VMを回収しません。`gc_live`もHTTP側の値です。streamのGC制御を終えてからワーカーのRSSを読み、既存のしきい値で判定します。

性能比較はGC制御のセッションを呼びません。`stream_sleep`のIrは、TCPセッションあたりの命令数です。計測窓には`ngx_stream_mrb_start_fiber`が`PERF_N`回必要です。HTTP制御の呼び出しは数えません。

レポートとJSONの既存のフィールド名は維持します。この行だけは`request`を含む名前もセッション単位です。ヘッダーにも単位を示し、JSONの各結果には`unit`を追加します。値は`session`または`request`です。

`ruby_calls`はHTTPとstreamのファイバー開始を含みます。GCの除外と警告・失敗のしきい値は変わりません。

測定用の両ビルドは`--with-stream`を付けます。更新後は`ONLY_RUN`を付けずにソークと性能比較を流してください。構成の変更を検出してビルドし直します。通常のビルドと統合テストの構成は変わりません。

共有TCPクライアントの検査は、ビルド前に自動で流れます。応答、EOF、タイムアウト、リセット、カウンターの値を、nginxなしで確かめます。単独では`ruby test/soak/tcp_client_test.rb`で実行できます。

### ソークのビルドと`Nginx::Debug`

`test/soak/run.sh`は、`test/build_release.sh`で`build_soak/`にビルドします。説明は下の「リリースのビルド」にあります。nginxとngx_mrubyは`-O2 -g`でビルドし、`MRB_GC_STRESS`も`--with-debug`も付けません。`build_config.rb`のgemは、`build_config.rb.lock`のコミットでビルドします。このビルドには、定義が2つ加わります。ngx_mrubyは`-DNGX_MRUBY_DEBUG_STATS`を付けてコンパイルし、mrubyは`-DMRB_USE_MALLOC_TRIM`を付けてコンパイルします。後者を付けると、`mrb_full_gc()`は`malloc_trim(0)`も呼びます。mrubyがフルGCを実行するのは、求められたときと、まれな場合だけです。求めるのは`GC.start`や`Nginx::Debug.gc`です。まれな場合とは、インクリメンタルGCが多すぎるオブジェクトを見つけたときや、メモリの確保に失敗したときです。そのため、サンプルの間のワーカーは、この定義が無いときと同じように動きます。

`-DNGX_MRUBY_DEBUG_STATS`を付けると、クラスの`Nginx::Debug`が加わります。`build.sh`のデフォルトのビルドには、このクラスがありません。`test.sh`は、このクラスをHTTPの反復sleepなどの統合テストで使います。

- `Nginx::Debug.gc`は、フルGCの`mrb_full_gc`を実行し、`nil`を返します。
- `Nginx::Debug.stats`は、次のSymbolをキーに持つHashを返します。
  - `gc_live`：`mrb->gc.live`の値です。
  - `gc_root`：nginxのプロセス全体で、ngx_mrubyがGCから守っているオブジェクトの数です。数えるのは2種類のオブジェクトで、呼び出し1回につき1つと数えます。1つは、`mrb_gc_register()`で登録して、まだ登録を外していないオブジェクトで、各mrb_stateのholderがこれにあたります。holderは`src/http/ngx_http_mruby_gc_roots.h`にあります。もう1つは、`ngx_mrb_gc_roots_add()`でholderに入れて、まだ`ngx_mrb_gc_roots_remove()`で外していないオブジェクトです。各ディレクティブのコンパイルしたコードもこれにあたり、mrb_stateを閉じるまで、スロットに残ります（`src/common/ngx_mruby_code.h`）。httpモジュールの分とstreamモジュールの分を足して数えます。即値はmrubyが登録しないので、数えません。ngx_mrubyが入れた数より多く外すと、この値は負になります。
  - `gc_root_fibers`：`gc_root`が数えるオブジェクトのうちの、fiberの数です。
  - `gc_arena_idx`：`mrb->gc.arena_idx`です。
  - `timers`：`Nginx::Async.sleep`のタイマーのうち、発火も削除もされていないタイマーの数です。
  - `stream_timers`：`timers`と同じ数え方で、`Nginx::Stream::Async.sleep`のタイマーの数です。
  - `stream_fibers`：streamのハンドラのfiberのうち、streamモジュールのmrb_stateのholderに保持されているものの数です。sleepした後で、終わっておらず、セッションも終わっていないfiberが入ります。この数は`gc_root_fibers`にも入ります。`stream_sleep`はセッションの待機中に2つのカウンターが増えることを確認し、終了後に0へ戻ることを確かめます。すべてのソークのサンプルで両方の値を検査し、表に表示します。
  - `gc_root_mruby`と`gc_root_fibers_mruby`：httpモジュールのmrb_stateにある、mruby自身の`_gc_root_`の配列の長さと、配列の中のfiberの数です。mruby 3.xと4.0は、そのmrb_stateで最初に`mrb_gc_register()`を呼んだときに、この配列を作ります。mruby 4.1は、代わりにGCのルートを`mrb->gc.root`に持つので、この2つのキーはありません。`gc_root`と違って、この2つの値には、mrubyとgemが登録したオブジェクトが入り、holderの中のオブジェクトは入りません。配列にあるのはhttpモジュールのholderで、holderの中のfiberではないからです。ソークテストはこの2つの値を確かめません。配列のあるバージョンのmrubyで、`gc_root`と比べるために出す値です。
- `Nginx::Debug.request_pool`は、Symbolの`blocks`と`large`をキーに持つHashを返します。`blocks`はリクエストのプールのメモリブロックの数、`large`はプールのlarge allocationのうち、まだ解放されていないものの数です。リクエストのハンドラとフィルタの外で呼ぶと、例外が発生します。イベントフィルタのテスト(`test/t/cases/event_filter.rb`)は、長いストリームを流し、`events=`に挙げたイベントの100番目と最後のイベントでこの値を読んで、2つが等しいことを確かめます。イベントフィルタの実行がイベントごとにプールからメモリを確保すると、このテストが失敗します。

`gc_root`と`gc_root_fibers`は、GCのルートをmrubyから読みません。mruby 4.1は、GCのルートを`_gc_root_`の配列に持たなくなったからです。配列から読むと、数はどのサンプルでも0になり、ソークテストは何も確かめずに通ってしまいます。ngx_mrubyはfiberをmrb_stateのholderに保持し、`src/http/ngx_http_mruby_core.c`の`ngx_mrb_gc_roots_add()`と`ngx_mrb_gc_roots_remove()`で数えます。`-DNGX_MRUBY_DEBUG_STATS`を付けると、`src/http/ngx_http_mruby_debug.h`は、`mrb_gc_register`と`mrb_gc_unregister`をマクロとして定義します。このマクロは、mrubyの関数を呼んでから、その呼び出しを数えます。そのため、このヘッダをインクルードするソースファイルの呼び出しは、後で加えた呼び出しも含めて、すべて数えられます。したがって、`src/http/`、`src/stream/`、`src/common/`の`.c`ファイルのうち、どちらかを呼ぶものは、`ngx_http_mruby_debug.h`をインクルードしなければなりません。`test/soak/run.sh`は、ビルドの前にこれを確かめ、インクルードしていないファイルがあれば止まります。定義が無いと、このヘッダはマクロを定義せず、呼び出しはmrubyの関数に直接届きます。

### 実行する

`soak.rb`は`/proc`を読むので、LinuxとCRuby 3.0以降が要ります。ほかのシステムでは、コンテナの中で実行してください。たとえば、次のようにします。

```console
$ docker run --rm --cap-add SYS_PTRACE -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates zlib1g-dev libpcre3-dev libssl-dev >/dev/null && sh test/soak/run.sh'
```

Linuxでは、次のように実行します。

```console
$ sh test/soak/run.sh                                  # build, then run the default scenarios
$ ONLY_RUN=1 sh test/soak/run.sh                       # run without building
$ ONLY_RUN=1 SOAK_SCENARIOS=sleep,disconnect SOAK_N=100000 sh test/soak/run.sh
```

最初の実行には数分かかります。gemをクローンし、mrubyとnginxをビルドするからです。linux/arm64の`ubuntu:22.04`のコンテナでは(2026-12-20)、シナリオの実行に約3分かかり、そのうち`agent_*`のシナリオが約130秒です。この130秒のうち、`agent_first_byte`が84秒、`agent_event_filter`と`agent_event_oversize`がそれぞれ9秒です。この測定は、`agent_event_change`と`agent_event_change_slow`を加える前のものです。`agent_first_byte`のリクエストは、10 msの期限と15 msのレスポンスのために、1つに約30 msかかります。`agent_json_read_file`には、さらに約2分かかります。64 KBのボディが一時ファイルを通るので、ハンドラで`body_json`を呼んでも呼ばなくても、1つのリクエストに約6 msかかります。メモリのテーブルには、シナリオごとに`VmRSS`、`Pss`、`Private_Dirty`の3つのレコードがあり、各サンプルの値をkBで、傾きをリクエストあたりのバイト数で示します。その下の結果のテーブルには、シナリオごとに1つのレコードがあります。ある値がサンプルの間で違うときは、すべての値を`/`で区切って示し、その理由をテーブルの下に挙げます。ログは`build_soak/nginx/soak/logs/`にあり、`error.<scenario>.log`、`stderr.<scenario>.log`、`mock.<scenario>.log`、`soak.log`の4種類です。`mock.<scenario>.log`は、`agent_*`のシナリオでモックのLLMが出力したもので、`soak.log`は`soak.rb`が出力した内容の記録です。

`test.sh`が止めるのは、自分が起動したnginxだけです。説明は上の「nginxを止める」にあります。また、`test.sh`のポートは、ソークテストのポートとは重なりません。

| 変数 | デフォルト | 意味 |
|---|---|---|
| `ONLY_RUN` | 未設定 | 設定すると、ビルドを飛ばす |
| `NUM_THREADS_ENV` | CPUの数の半分 | ビルドの並列数。`build.sh`に渡す |
| `SOAK_SCENARIOS` | デフォルトのシナリオ全部 | カンマで区切ったシナリオの名前 |
| `SOAK_N` | 20000 | ウォームアップの後に、シナリオごとに送るリクエストの数 |
| `SOAK_WARMUP` | 2000 | 最初のサンプルを取る前に送るリクエストの個数 |
| `SOAK_CONCURRENCY` | 8 | 接続の数。`disconnect`ではスレッドの数を表す |
| `SOAK_PORT_BASE` | 12360 | シナリオのポート。`sub_request`のバックエンドは次の番号を使い、モックのLLMはさらにその次の番号を使う |
| `SOAK_RSS_STEP_KB` | 512 | 最後のウィンドウでのVmRSSの上限。単位はkB |
| `SOAK_RSS_TOTAL_KB` | 1024 | 最初のサンプルから最後のサンプルまでのVmRSSの上限。単位はkB |
| `SOAK_WINDOWS` | 6 | ウォームアップの後のウィンドウの数。2以上にする |
| `SOAK_SLOPE_B` | 8 | `Pss`と`Private_Dirty`の傾きの上限。単位はリクエストあたりのバイト |
| `SOAK_REQUIRE_SMAPS_ROLLUP` | 未設定 | 1にすると、`smaps_rollup`を読めないシナリオを失敗にする。CIのジョブが設定する |

### 性能の比較に入れたSSEのイベントフィルタのシナリオ

これらのシナリオは、`proxy_stream_plain_*`と`responses_stream_plain_*`と同じストリームで、`mruby_output_event_filter`([ディレクティブ](../../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code))を測ります。テンプレートは`test/soak/nginx.event.conf`です。このディレクティブの無いnginxはこの設定で起動しないので、専用のテンプレートにしています。そのため、ディレクティブの無いベースには数値が無く、その行は`n/a (base: unknown directive)`になります。

| シナリオ | location | フィルタがすること |
|---|---|---|
| `event_plain_*` | `/v1/plain` | フィルタを置かない。同じストリームを比べる基準になる。イベントの数は、50のdeltaで55、1000のdeltaで1005 |
| `event_scan_*` | `/v1/scan` | ストリームに無い名前だけを`events=`に指定する。すべてのイベントを区切り、Rubyは実行しないので、Cのスキャンだけの命令の数になる |
| `event_filter_*` | `/v1/events` | `message_start`と`message_delta`を指定して`agent_event_usage.rb`を実行する。スキャンに加えて、この2つのイベントでRubyを実行し、Rubyは`Nginx::Filter::Event#json`でusageを読んで2つの変数に入れる |
| `responses_event_filter_50` | `/v1/responses/events` | 同じハンドラを、Responsesのストリーム(58のイベント)の`response.created`と最後の`response.*`のイベントで実行する。`response.completed`のデータは1,184バイト |

次の2つのシナリオは、50のdeltaのストリームで、`change`を付けたフィルタを測ります。テンプレートは`test/soak/nginx.event_change.conf`です。フィルタが`change`を知らないnginxはこの設定で起動しないので、専用のテンプレートにしています。そのようなベースとの比較では、上と同じように`n/a`になります。

| シナリオ | location | フィルタがすること |
|---|---|---|
| `event_change_pass_50` | `/v1/pass` | `events=content_block_delta change`で`agent_event_text.rb`を実行する。50のdeltaを1つずつ止め、Rubyが`Nginx::Filter::Event#json`でテキストを読んだ後、届いたまま送る |
| `event_change_data_50` | `/v1/data` | 同じ指定で`agent_event_replace.rb`を実行する。加えて、Rubyがdeltaごとにデータを置き換える(`#data=`) |

`event_scan_50`との差が、50回のRubyの実行と、イベントを止めておく処理の分になります。1つのリクエストでRubyを50回実行するので、送る回数は`PERF_N`の10分の1です。次の値は、2026-12-26に、同じコードの2つのビルドを測ったものです(nginx 1.31.11、Ubuntu 22.04のgcc 11とvalgrind 3.18.1、aarch64のコンテナ)。GCを除いたリクエストあたりのIrです。

| シナリオ | 20000リクエスト、2つのビルド | 2000リクエスト、2つのビルドを2回ずつ |
|---|---|---|
| `event_change_pass_50` | 565,797と565,756 | 566,232から566,704 |
| `event_change_data_50` | 1,087,955と1,087,869 | 1,089,044から1,090,263 |

短いウィンドウでも十分です。値は長いウィンドウの値から0.3%以内で、コレクタはその間に345回と524回呼び出されます。CIの`perf`ジョブでは、20000リクエストのとき、この2つのシナリオが、全シナリオの28分のうち8分を使っていました([実行51503678082](https://github.com/matsumotory/ngx_mruby/actions/runs/51503678082))。

デフォルトのセットには、この2つと、上の50のdeltaの4つのシナリオが入ります。`_1000`のシナリオは、`PERF_SCENARIOS`で指定し、`PERF_N`を小さくして測ります。`PERF_N`が4000のとき、シナリオ1つに、ビルドごとに約33秒かかりました。

2026-12-06の測定です。このフィルタを加えたプルリクエスト([#931](https://github.com/matsumotory/ngx_mruby/pull/931))を、レビューの指摘を直した後に、nginx 1.31.8、Ubuntu 22.04(gcc 11、valgrind 3.18.1)、aarch64のコンテナで測りました。50のdeltaは`PERF_N=20000`、1000のdeltaは`PERF_N=4000`です。値は、GCを除いたリクエストあたりのIrと、リクエストあたりの`ngx_mrb_start_fiber`の呼び出し数です。

| ストリーム | `event_plain_*` | `event_scan_*` | `event_filter_*` | `event_filter_*`の`ruby_calls` |
|---|---|---|---|---|
| 50のdelta、6,667バイト、55のイベント | 53383 | 106551 | 146240 | 3.00 |
| 1000のdelta、121,619バイト、1005のイベント | 430598 | 1358112 | 1404400 | 3.00 |
| Responses、50のdelta、13,677バイト、58のイベント | - | - | 202284(`responses_event_filter_50`) | 3.00 |

- スキャンの命令の数は、`event_scan_*`から`event_plain_*`を引いた値です。6,667バイトで53,168 Ir、1バイトあたり7.97 Ir(1イベントあたり967 Ir)でした。121,619バイトでは927,514 Ir、1バイトあたり7.63 Ir(1イベントあたり923 Ir)でした。CIの`perf`ジョブのx86-64のランナーでは、50のdeltaで1バイトあたり8.78 Irでした。スキャンは、フィールド名とイベント名を1バイトずつ読み、`data`の行の値ではCRとLFを8バイトずつ探します。モックのイベントは短く(約121バイトで、そのうち26バイトが`event: content_block_delta`)、8バイトずつの探索よりも行ごとの処理の命令の数が大きくなります。50のdeltaのプロファイルでは、リクエストあたり、スキャンの関数が37,326 Ir、各フィールドの始まりと終わりの関数が約7,800 Irでした。
- Rubyの分の命令の数は、`event_filter_*`から`event_scan_*`を引いた値です。50のdeltaで39,689 Ir、1000のdeltaで46,288 Irでした。計画は`hello`の11,856 IrをHとして目標を決めており、この値はそれぞれ3.3 Hと3.9 Hです。この中には、2回のRubyの実行(上の、Rubyの呼び出しを1回増やしたときの増分では、GCを除いて1回あたり約2,700 Ir)、2つのイベントのデータのコピー、ハンドラの処理が入ります。ハンドラの処理は、`Nginx::Filter::Event.new`、パスの先頭のメンバーだけを読む`#json`、`Nginx::Var`による2つの変数の設定です。
- Rubyは、どちらの長さでもリクエストあたり2回、指定したイベントでだけ実行されます。aarch64では`ruby_calls`が3.00になります。再利用するfiberのレコードを消す`memset`から、callgrindが`ngx_mrb_start_fiber`への2つ目の入り口(`ngx_mrb_start_fiber'2`、約1,040 Ir)をリクエストごとに1回記録するためです。`ngx_mrb_fiber_init`と`mrb_fiber_new`の呼び出しは2回です。

### 性能の比較に入れたレスポンスボディの読み取りのシナリオ

この節の`body_*`のシナリオは、`proxy_plain_2k`と`proxy_plain_64k`と同じリクエストで、`mruby_output_body_reader`(以下、リーダー。[ディレクティブ](../../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code))を測ります。テンプレートは`test/soak/nginx.body_reader.conf`です。このディレクティブの無いnginxはこの設定で起動しないので、専用のテンプレートにしています。そのため、ディレクティブの無いベースには数値が無く、その行は`n/a (base: unknown directive)`になります。

| シナリオ | location | リーダーがすること |
|---|---|---|
| `body_plain_2k`、`body_plain_64k` | `/v1/plain` | 何もしない。このlocationにはリーダーが無いが、設定のほかのlocationにあるので、各レスポンスはリーダーのヘッダフィルタとボディフィルタを通る。どちらのフィルタも、このlocationにリーダーが無いことを確かめて、次のフィルタへ渡す |
| `body_reader_2k`、`body_reader_64k` | `/v1/read` | モックが`Content-Length`付きで返す229バイトか231バイトのJSONのレスポンスを保持し、最後のバイトでRubyを1回実行する。Rubyのコードは`agent_body_usage.rb`で、`Nginx::Filter::Body#json`でusageを読み、`Nginx::Var`で2つの変数に入れる |

2つのサイズの違いはリクエストのボディで、リーダーはこれを読みません。レスポンスは、どちらも短いJSONのメッセージです。4つのシナリオは、どれもデフォルトのセットに入ります。

最初の測定は2026-12-10です。ベースは`next`の`f67c27f39`、ヘッドはこれらのシナリオを加えたプルリクエスト([#981](https://github.com/matsumotory/ngx_mruby/pull/981))で、バイナリは同じです。nginx 1.31.10、Ubuntu 22.04のgcc 11とvalgrind 3.18.1、aarch64のコンテナで、`PERF_N=20000`で測りました。この表の行では、2つのビルドの差はリクエストあたり2 Ir以下でした。表の値はヘッドのものです。値はリクエストあたりのIrで、GCを除いた値を書き、GCを含む値を括弧に入れて並べます。最後の列は、リクエストあたりの`ngx_mrb_start_fiber`の呼び出し数です。

| リクエスト | `proxy_plain_*` | `body_plain_*` | `body_reader_*` | `body_reader_*`の`ruby_calls` |
|---|---|---|---|---|
| 2 KB | 21666 | 21230 | 41655(47147) | 1.00 |
| 64 KB | 21974 | 21557 | 42161(47654) | 1.00 |

- リーダーの命令の数は、`body_reader_*`から`body_plain_*`を引いた値です。GCを除いて、2 KBで20,425 Ir、64 KBで20,604 Irでした。GCを含むと、25,917 Irと26,097 Irです。計画は`hello`の11,856 IrをHとしており、この値はどちらのサイズでも1.7 Hです。Rubyは、どちらのサイズでもリクエストあたり1回実行されます。
- `body_reader_2k`から`body_plain_2k`を引いた25,921 Irの内訳を、コードのソースファイルごとに、self costで求めました。使ったのは、ヘッドを別にビルドし、callgrindで測った2つのプロファイルです。このプロファイルの値は、リクエストあたり47,151 Irと21,230 Irでした。`gc.c`以外のmrubyが7,645 Irです。これには、VM、`Nginx::Filter::Body.new`と`#json`と`Nginx::Var`のメソッドの探索、HashとStringの処理が入ります。ngx_mrubyのJSONの読み取り(`src/http/ngx_http_mruby_json.c`)が5,950 Irです。この処理は、`#json`の最初の呼び出しでレスポンスの229バイト全体を検証し、usageのHashを作ります。mrubyの`gc.c`が5,794 Irです。Cライブラリが3,909 Irで、`malloc`と`free`、`memcpy`、`memset`と、gccがインライン展開するヘッダの文字列の関数が入ります。nginxが1,437 Ir、`Nginx::Var`の2つの変数を扱う`src/http/ngx_http_mruby_var.c`が495 Irです。ファイバーでコードを動かす処理など、ngx_mrubyのそのほかのCが440 Irです。リーダー自身のCは252 Irで、この処理は、ボディを専用のバッファに保持し、Rubyのコードを実行した後で解放します。
- リーダーの無いlocationでは、リーダーのフィルタはリクエストあたり46 Irを使います。そのうち、ヘッダフィルタが20 Irです。ボディフィルタは、レスポンスのバイトを渡す呼び出しと最後のバッファを渡す呼び出しの2回呼ばれ、それぞれ13 Irです。どちらのフィルタも、locationの設定にリーダーが無いことを確かめて、次のフィルタを呼びます。`callgrind_annotate`は、2回のうち1回の命令を、`ngx_http_mruby_body_reader.c`の`ngx_output_chain`という名前で別の行に出します。ディレクティブを外した同じテンプレートでは、nginxはどちらのフィルタも入れません。同じビルドでこの設定を測ると、2 KBは21,467 Ir、64 KBは21,822 Irで、`body_plain_*`より237 Irと265 Ir多くなりました。2 KBだけ別にプロファイルを取ると、差は236 Irで、2つのソースファイルに分かれました。ディレクティブがあるときの`ngx_http_mruby_body_reader.c`の46 Irと、ディレクティブが無いときにCライブラリの`malloc.c`で多く動いた282 Irです。ディレクティブがあると、nginxは起動時に設定をより多く読み込み、ngx_mrubyはリーダーのスクリプトをコンパイルします。そのぶんヒープの状態が変わり、`malloc`の命令の数もその状態で変わります。shared dictのシナリオでも、測らないlocationにハンドラを1つ加えただけで、同じバイナリの差が変わりました。

### 性能の比較に入れたリファレンス実装のエージェントプロキシのシナリオ

`reference_stream_50`は、計画の第8節にあるとおり、`examples/agent-proxy/`のリファレンス実装のエージェントプロキシを端から端まで測ります。測る処理は次のとおりです。accessハンドラが、キーを確かめ、`body_json`で`model`を読み、shared dictで予算を確かめて、転送先を選びます。nginxがストリームを中継します。イベントフィルタが、`message_start`と`message_delta`から使用量を読みます。logハンドラが、2回の`incr`で使用量を計上します。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。`test/soak/nginx.reference.conf`は、`__SOAK_EXAMPLE_HTTP__`の位置に、例の`nginx.conf`の`http {}`ブロックを入れます。そのとき、`test/soak/scenarios.rb`の`reference_http`が挙げる箇所を変えます。変えるのは、`proxy.rb`と`tables.rb`のパス、シナリオのポートでの`listen`、ほかのテンプレートと同じ`/status`と`/debug/stats`のlocation、`access_log off`、プロバイダaとして使うシナリオのモックのポートです。リクエストは、`proxy_stream_plain_50`と同じ2 KBのMessages APIのボディに`"model": "mock-claude-large"`と`x-api-key: local-key-team`を付けたもので、レスポンスは同じ50のdeltaのストリームです。

2026-12-06の測定です。このシナリオを加えたプルリクエスト([#933](https://github.com/matsumotory/ngx_mruby/pull/933))を、nginx 1.31.8、Ubuntu 22.04(gcc 11、valgrind 3.18.1)、aarch64のコンテナで、`PERF_N=20000`で測りました。リクエストあたり249,813 Irで、GCを除くと217,237 Ir、GCとキャッシュに当たらない2回の定数の参照を除くと216,812 Irです。Rubyの実行はリクエストあたり5.00回です。`proxy_stream_plain_50`(54,065 Ir)との差は162,747 Irで、そのうち91,678 Irは`event_filter_50`のイベントフィルタの分、71,069 Irは、accessハンドラとlogハンドラを実行する分と、`events=`に挙げた名前が多い分です。詳しくは、この例の設計の文書([agent-proxy-example.md](../../proposals/archive/agent-proxy-example.md))の第8節にあります。

### しきい値とキャリブレーション

VmRSSの2つの上限は、2026年10月3日にデフォルトのシナリオを実行した結果から決めました。環境は、nginx 1.31.6、Ubuntu 22.04、gcc 11、glibc 2.35です。実行した場所は、aarch64のコンテナと、x86_64のCIの`soak`ジョブです。テーブルの値は、そのレコードのすべてのシナリオと実行のうちで、最も大きい値を選んで示します。

| 実行 | 最後のウィンドウの増分 | 最初のサンプルからの増分 |
|---|---|---|
| aarch64のコンテナ、3回実行、`SOAK_N=20000`、`MRB_USE_MALLOC_TRIM`を付けないとき | +144 kB | +212 kB。減る向きには最大で-1076 kB |
| aarch64のコンテナ、1回実行、`SOAK_N=100000`、`MRB_USE_MALLOC_TRIM`を付けないとき | +288 kB | +3396 kB (`disconnect`) |
| aarch64のコンテナ、10回実行、`SOAK_N=20000` | +112 kB (`sub_request`) | +204 kB (`sleep`) |
| aarch64のコンテナ、1回実行、`SOAK_N=100000` | +68 kB (`file`) | +160 kB (`file`) |
| x86_64のCI、4回実行、`SOAK_N=20000` | +144 kB (`filter`) | +236 kB (`sleep`) |
| aarch64、3回、`SOAK_N=20000`、`agent_*`、2026年10月4日の実行 | +28 kB (`agent_stream`) | +32 kB、シナリオは`agent_upstream_reset` |
| x86_64のCI、実行37152930938と37156005549、`SOAK_N=20000`、`agent_*`、2026年10月4日の2回の実行 | +16 kB、シナリオは`agent_stream`と`agent_client_abort` | +84 kB (`agent_stream`と`agent_client_abort`) |

`malloc_trim(0)`が無いと、`SOAK_N=300000`の`disconnect`のシナリオでは、VmRSSがウィンドウごとに+2832 kB、-788 kB、+1088 kB動きました。最後のウィンドウの上限を512 kBにすると、この動きは上限を超えます。それでも、このシナリオのカウンタは同じままで、全体の増分は`SOAK_N=100000`のときより小さくなりました。`malloc_trim(0)`があると、最も大きい増分は、最後のウィンドウで144 kB、全体で236 kBです。デフォルトの上限は、最後のウィンドウで512 kB、全体で1024 kBで、それぞれこれらの約3.5倍と約4.3倍です。最後のウィンドウの上限を緩いほうにしたのは、共有のCIのランナーで、1つのウィンドウが144 kB増えたためです。全体の上限が見つけるのは、リクエストあたり約50バイト以上のリークです。それより小さなリークは、`SOAK_N`がデフォルトの20000なら、1024 kBに届きません。比較のために挙げると、リクエストあたり4 kBリークするビルドは、デフォルトの`SOAK_N`と`SOAK_WINDOWS`では、ウィンドウごとに約13 MB増えます。上のテーブルの実行は、ウィンドウが3つでした。6つにすると、最後のウィンドウのリクエストは半分になるので、512 kBの上限はさらに緩くなります。

`Pss`と`Private_Dirty`の傾きの上限は、2026年11月25日にデフォルトのシナリオを実行した結果から決めました。環境は、nginx 1.31.8、Ubuntu 22.04、gcc 11、glibc 2.35、Linux 6.12で、aarch64のコンテナの中で、root以外のユーザーで実行しました。`SOAK_WINDOWS`はデフォルトの6です。そのうえで、x86_64のCIの`soak`ジョブ（[実行45584255847](https://github.com/matsumotory/ngx_mruby/actions/runs/45584255847)）の値とも比べました。テーブルの値は、カラムごとに、そのレコードにあるすべての実行とシナリオのうちで、最も小さい傾きと最も大きい傾きです。単位はリクエストあたりのバイトです。

| マシン | `SOAK_N` | 実行の回数 | `Pss` | `Private_Dirty` | `VmRSS`の傾き。上限では確かめない |
|---|---|---|---|---|---|
| aarch64 | 20000 | 5 | -3.8から+2.5 | -1.6から+0.5 | -1.1から+8.4 |
| aarch64 | 100000 | 1 | -0.3から+0.3 | -0.2から+0.1 | -0.2から+1.4 |
| x86_64のCI | 20000 | 1 | -1.1から+1.2 | -1.1から+1.2 | -0.7から+8.2 |

`VmRSS`の傾きは、比べるために示すだけです。`VmRSS`は、実行の途中で1回だけ約120 kB増えると、それだけでリクエストあたり約8バイトの傾きになります。上限のリクエストあたり8バイトは、`Pss`の傾きの最大の約3倍、`Private_Dirty`の傾きの最大の6.7倍です。これらの実行で`Private_Dirty`がサンプルの間で増えたのは最大で32 kBでした。3つ目か4つ目のウィンドウで1回だけ約120 kB増えると、それだけで上限に届きます。傾きの上限は、デフォルトの`SOAK_N`で、リクエストあたり8バイト以上のリークを見つけます。これは、`VmRSS`の全体の上限が見つけるリークの約6分の1の大きさです。HTTPのハンドラが動くたびに`malloc(16)`を1つリークさせたビルドで試しました。リークするのはCのヒープの32バイトのチャンクで、このビルドはそのチャンクに書き込みます。このビルドでは、`Pss`と`Private_Dirty`の傾きがリクエストあたり34.6から85.2バイトになり、HTTPの12のシナリオがすべて失敗しました。そのうち9つでは、`VmRSS`は2つの上限に収まっていました。そのときの全体の増分は704から788 kBです。HTTPのハンドラを動かさない`stream_sleep`は通りました。リクエストあたり8バイトより小さなリークを探すには、`SOAK_N`を上げてください。`SOAK_N`を上げると、傾きのばらつきも小さくなるからです。

### シナリオを追加する

1. `test/soak/nginx.conf`にlocationを加えます。ハンドラを使うなら、ハンドラのファイルを`test/soak/handlers/`に加えます。そのディレクトリのパスには`__SOAK_HANDLERS__`を使い、2つ目のserverには`__SOAK_BACKEND_PORT__`を使います。モックのLLMを後ろに置くシナリオは、代わりに`test/soak/nginx.agent.conf`に加え、モックには`__SOAK_MOCK_PORT__`を使います。
2. `test/soak/scenarios.rb`の`SCENARIOS`に`Scenario`を加えます。パス、リクエストヘッダ、期待するボディとレスポンスヘッダ、モードを指定します。モードは`:keepalive`、`:disconnect`、`:abort`、`:cut`のどれかです。エージェントのテンプレートのシナリオでは、`conf: 'nginx.agent.conf'`、リクエストのメソッドとボディ、`mock:`も設定します。`mock:`にはモックのオプションを指定し、デフォルトのままなら`[]`にします。フィールドの一覧は、そのファイルの先頭のコメントにあります。
3. `test/soak/soak.rb`の`DEFAULT_SCENARIOS`にシナリオの名前を加えます。ソークテストを3回実行し、すべてのカウンタが同じままで、VmRSSと、`Pss`と`Private_Dirty`の傾きが上限に収まることを確かめます。あるカウンタが増え続けるなら、そのシナリオは問題を見つけました。シナリオを通すために、上限を上げたり、比較を外したりしないでください。脆弱性の可能性があるときは、`SECURITY.md`に書いてある方法で、非公開で報告してください。
4. `:keepalive`のシナリオは、下の性能の比較でも測れます。`test/perf/perf.rb`の`DEFAULT_SCENARIOS`に名前を加え、性能の比較の「しきい値とキャリブレーション」にある、変更の無い比較をそこで流して確かめてください。

## イメージとソースのtarball

v3系のリリースは、GHCRにイメージを公開し、ソースのtarballを付けます。使い方は、インストールの手順の[イメージで導入する](../install/README.md#イメージで導入する)と[ソースのtarballからビルドする](../install/README.md#ソースのtarballからビルドする)にあります。v2系には、どちらもありません。使うファイルは次のとおりです。

| ファイル | 役割 |
|---|---|
| `dist/make_tarball.sh COMMIT VERSION OUT_DIR` | `ngx_mruby-VERSION.tar.gz`を作る。中身は、コミットの`git archive`、`build_config.rb.lock`のサードパーティのgem、mruby-redisのhiredisである。トップページの絵は入らない(`site/src/home-page/.gitattributes`の`export-ignore`。GitHubのソースの書庫にも入らない)。数十MBあり、ngx_mrubyのビルドには要らないからである。gemは、ロックのコミットだけを持つgitのリポジトリとして`mruby/build/repos/<build>/`に置く。hiredisは、`mrbgem.rake`が示すタグとコミットで`mruby/build/host/mrbgems/mruby-redis/`に置く。mrubyのビルドとgemはそのチェックアウトを見つけ、何もcloneしない。最上位の`bundled_sources.json`が、同梱したソースを、リポジトリ、ライセンス、ライセンスのファイルとともに挙げる。コミットかバージョンも、分かるものには書く。`linked`は、モジュールがそのソースを含むかどうかを示す。git、ruby、GNU tar、GitHubへのアクセスが要る |
| `dist/vendored_sources.json` | ngx_mrubyのツリーかgemの中にあるほかのプロジェクトのソースのうち、ロックに載らないもの(Prism、mruby-onig-regexp、Onigmoなど)の一覧。それぞれのライセンスと、分かるものはコミットを書く。`make_tarball.sh`が、これを`bundled_sources.json`に加える。取り込んだソースを変えるときは、この一覧の項目も変える。`mrbgems/`にあるほかの作者のgemの項目が無いときと、項目がツリーと合わないときは、`make_tarball.sh`が止まる |
| `dist/Dockerfile` | tarballを置いたディレクトリから、公式のnginxイメージ(`NGINX_IMAGE`。DebianかAlpine)をベースにしたイメージをビルドする。builderのステージは、ビルドに要るパッケージを入れ、イメージの`NGINX_VERSION`のnginxのソースを取得する。取得は`dist/fetch_nginx.sh`が行い、nginxの開発者の鍵で署名を確かめる。その後、`RUN --network=none`で`dist/build_modules.sh`を動かすので、tarballに含まれないソースをビルドが必要とすると、ビルドが失敗する |
| `dist/build_modules.sh` | イメージの`nginx -V`の引数に、NDKとngx_mrubyの`--add-dynamic-module`を加えてnginxをconfigureする。mrubyはリリースのビルドと同じく`-O3 -g`でビルドし、`MRB_GC_STRESS`は付けない。最後に`make modules`を流す |
| `dist/check_image.sh IMAGE VERSION` | pushする前のイメージの検査。両方のモジュールの`ldd`が、すべてのライブラリをイメージの中で見つけること。`/etc/nginx/nginx.conf`が2つの`load_module`の行で始まり、`nginx -t`が通ること。スクリプトが書いた`server`の設定でnginxを起動し、2つの応答が`Nginx.module_version`を返すこと。1つは`mruby_content_handler_code`の応答で、もう1つは、NDKを通して`mruby_set_code`が設定した変数を返す応答である。イメージの`bundled_sources.json`に、既定のビルドがモジュールにリンクするソースが載っていること。そこに書かれたライセンスのファイルが、すべてイメージにあること。バージョンは、`MODULE_VERSION`と同じく、pre-releaseの部分を除いて比べる |
| `dist/sbom_add_bundled.rb` | syftがイメージから作るSPDXのSBOMに、`bundled_sources.json`から、モジュールが含むソース(mruby、Prism、NDK、gem、hiredis、Onigmoなど)を加える。イメージのパッケージのデータベースには、モジュールに組み込んだものが載っていないので、syftはベースのイメージのパッケージしか挙げない |

これらの検査は、モジュールがイメージの中で読み込まれて応答することを確かめます。ngx_mrubyそのものはテストしません。ngx_mrubyはスイートがテストします。スイートの動的モジュールのセル(`BUILD_DYNAMIC_MODULE`)は、makeの変数`NDK_CONFIG_ADD_MODULE_OPT_NAME=--add-dynamic-module`でNDKも動的モジュールにビルドします。そして、イメージと同じく、`ndk_http_module.so`を`ngx_http_mruby_module.so`より先に読み込みます。自分でnginxを起動するスイートのヘルパーは、この2つの`load_module`の行を`test/t/cases/_dynamic_modules.rb`から取ります。`build.sh`は、これまでどおりNDKをnginxにリンクし、`ngx_http_mruby_module.so`はNDKのシンボルをnginxのバイナリから取ります。`NDK_LINKED=1 BUILD_DYNAMIC_MODULE=1 sh test.sh`は、この構成でビルドします。makeの変数を`--add-module`のままにし、テストの設定とヘルパーは`ngx_http_mruby_module.so`だけを読み込みます。PRのセルは、イメージと同じくNDKを動的モジュールにしたままです。全セルのうち、動的モジュールのnginx 1.31.11の1つのセルが`NDK_LINKED`で動きます(夜間の実行、タグ、ラベル`full-matrix`、「Run workflow」)。`test.sh`は、インストールの後に`nginx -V`でNDKをどう加えてconfigureしたかを読み、実行が求める形と違えば止まります。逆の形でconfigureしたビルドのディレクトリで、ビルドがnginxをconfigureし直さなかったときに、これが起きます。そのときは、`objs/Makefile`を消して`ONLY_BUILD_NGX_MRUBY`なしで流すよう表示します。同じ`build_dynamic/`で`NDK_LINKED`を逆の値にして流すと、前の実行の`ndk_http_module.so`がインストール先に残ります。`NDK_LINKED`のときは、テストの設定もヘルパーも、これを読み込みません。

ワークフローは次の2つです。どちらも、`dist/`か2つのワークフローのファイルを変える`next`へのreadyのPRで動き、ビルドと検査だけをして何も公開しません。`tarball.yml`は、ネットワーク無しでビルドするためにtarballに入れるものを決めるファイルをPRが変えたときにも動きます。そのファイルは、`build_config.rb`、`build_config.rb.lock`、`mrbgems/`の下の`mrbgem.rake`(そこのgemは、ビルドがcloneする依存を加えられます)、gemをcloneしlockを読む`mruby/lib/mruby/`の`load_gems.rb`、`command.rb`、`lockfile.rb`です。`dist/vendored_sources.json`に載っているPrismと、`mrbgems/`にあるほかの作者のgemをPRが変えたときにも動きます。このワークフローのジョブは1つで、builderのステージをネットワーク無しでビルドします。そのため、ビルドに取得を加える変更は、リリースの日ではなくPRで失敗します。`images.yml`は、8つのセルに時間がかかるので、狭い条件のままにします。Draftでは何も動きません。

- `images.yml`：セルは、実行を始めたときの`nginx:mainline`と`nginx:stable`の最新のnginxを、DebianとAlpineで、`amd64`(`ubuntu-24.04`)と`arm64`(`ubuntu-24.04-arm`)向けにビルドする8つです。ベースのイメージはdigestで指定します。`source`のジョブがtarballを用意します。タグでは、リリースのassetを取得し、tarballのワークフローとタグのコミットを指定した`gh attestation verify`で確かめます。リリースにtarballが無いときは、ジョブが失敗します。PRとブランチでは、チェックアウトから作ります。各`build`のジョブは、セルをOCIのレイアウトのアーカイブ(buildxのdocker exporterでOCIのmedia typeを指定)にビルドしてDockerに読み込み、`dist/check_image.sh`で検査し、SBOMを作ります。`v3.*`のタグのpushと、`publish`入力を付けたタグでの「Run workflow」では、さらに3つのジョブが動きます。`publish`は、各イメージを`skopeo`でdigestを指定してpushし、provenanceとSBOMのattestationを作ってGHCRにpushします。`manifest`は、タグごとに2つのアーキテクチャのmanifest listを作ります。pre-releaseでない最新のリリースでは、`mainline`や`latest`のように、指すイメージが新しいリリースで変わるタグも付けます。どのリリースが最新かは、タグを付ける直前に読みます。また、すべてのタグの`manifest`は1つずつ順に動きます。そのため、古いリリースの実行がこれらのタグを戻すことはありません。`attest-lists`は、各manifest listのprovenanceを作ります。「Run workflow」の`lines`と`libcs`の入力は、新しいベースのイメージでリリースのイメージを作り直すときに、セルを選びます。
- `tarball.yml`：tarballを作り、それを使って`nginx:mainline`で`dist/Dockerfile`のbuilderのステージをビルドします。このビルドはネットワークを使いません。`release`入力にDraftのリリースのタグを付けて`next`で「Run workflow」を流すと、続けて`attach`のジョブが動きます。`attach`は、Draftの対象のコミットが実行のコミットと違うときと、プレリリースの印がタグと合わないときに止まります。合っていれば、tarballのattestationを作ってDraftにアップロードします([docs/releases/README.md](../../releases/README.md)の「The GitHub release」)。

ビルドと検査のジョブは`contents: read`だけを持ちます。`source`は、assetを確かめるために`attestations: read`も持ちます。書き込みの権限(`packages: write`、`id-token: write`、`attestations: write`、アップロードの`contents: write`)は、`publish`、`manifest`、`attest-lists`、`attach`だけが持ちます。初めの3つは`if: needs.plan.outputs.publish == 'true' && github.event_name != 'pull_request'`を持ち、`attach`は「Run workflow」でだけ動きます。このリポジトリのブランチからのPRは、ジョブが宣言した書き込みの権限をそのまま持つので、イベントではなくジョブで分けます。ワークフローは`GITHUB_TOKEN`だけを使い、ほかのシークレットは使いません。actionはコミットで固定し、zizmorが検査します。`actions/attest`は`create-storage-record: false`で動かします。storage recordは組織のページに載せる記録で、`artifact-metadata: write`の権限が要ります。このリポジトリは個人のアカウントのものなので、storage recordを作りません。

2つのワークフローは`next`にしかありません。「Run workflow」で動かせるのは、ほかのトリガーで一度動いたワークフローだけです。2つを加えた#926のreadyの実行が、その最初の実行です。

これらのファイルを変えるPRをreadyにする前に、作者はheadのチェックアウトで次を流します。macOSでは、スクリプトがGNU tarを使うので、tarballはLinuxのコンテナで作ります。

```sh
sh dist/make_tarball.sh HEAD 3.0.0-dev .claude/tmp/dist/ctx
for base in nginx:mainline nginx:mainline-alpine nginx:stable nginx:stable-alpine; do
  docker build -f dist/Dockerfile --build-arg NGINX_IMAGE=$base \
    --build-arg NGX_MRUBY_VERSION=3.0.0-dev -t ngx-mruby-dist:${base#nginx:} .claude/tmp/dist/ctx
  sh dist/check_image.sh ngx-mruby-dist:${base#nginx:} 3.0.0-dev
done
```

Apple siliconでは、これが`arm64`のセルです。`amd64`のセルは、`--platform linux/amd64`を付けると、エミュレーションで同じようにビルドできます。ただし遅くなります。PRの実行は、8つのセルをすべてそれぞれのrunnerでビルドします。zizmorは[ワークフローの静的解析](#ワークフローの静的解析)のとおりに流し、`test/ci/`を変えたときは`sh test/ci/changes_test.sh`も流します。

PRの実行で動かない部分には、専用のテストがあります。対象は、新しいリリースで指すイメージが変わるタグ、tarballの無いリリースのタグ、Draftの確認、`image_rebuilds.sh`の比較です。テストは、偽の`docker`、`gh`、`curl`を使って、ワークフローのステップのシェルをそのまま動かします。CIのジョブは、このテストを流しません。`images.yml`、`tarball.yml`、`image_rebuilds.sh`を変えるPRの作者が、PRをreadyにする前に流します。Ruby、bash 4以降、git、jqが要るので、macOSではLinuxのコンテナで流します。

```sh
ruby .github/scripts/test_release_workflows.rb
```

## リリースのビルド

`sh test/build_release.sh SOURCE_DIR BUILD_DIR`は、リリースに近いオプションで、ngx_mrubyを静的モジュールとして組み込んだnginxをビルドします。nginxとngx_mrubyは`-O2 -g`でビルドし、mrubyは、mrubyのgccのツールチェインが決めるフラグでビルドします。そのフラグは`-O3 -g`です。`test.sh`が加える`MRB_GC_STRESS`と、`--with-debug`は付けません。`build_config.rb`のgemは、gemのロックのコミットでビルドします。ロックの説明はこの下にあります。ソークテストと性能の比較は、このスクリプトでビルドします。オプションが混ざらないように、それぞれ専用のディレクトリにビルドします。

| ビルド | ディレクトリ | 加えるオプション |
|---|---|---|
| `test/soak/run.sh`のソークテスト | `build_soak/` | ngx_mrubyに`-DNGX_MRUBY_DEBUG_STATS`を`RELEASE_CC_OPT`で加え、mrubyに`-DMRB_USE_MALLOC_TRIM`を`NGX_MRUBY_CFLAGS`で足す |
| 性能の比較の`test/perf/run.sh`と`test/perf/compare.sh` | `build_perf/head/`、`build_perf/base/` | 無し。どちらの定義を付けても、測るプロセスに余分なコードが加わるため |

`SOURCE_DIR`はビルドするチェックアウトで、スクリプトは、そのチェックアウト自身が持つビルドのファイルを使います。`build.sh`、`configure`、`build_config.rb`などです。そのため、プルリクエストのベースは、ベース自身のビルドの仕方でビルドされます。スクリプトはソースを`BUILD_DIR/tree`にコピーし、そこで`build.sh`を実行して、nginxを`BUILD_DIR/nginx`にインストールします。その結果、スクリプトは、`build/`ディレクトリ、`mruby/build`、`test.sh`が生成した`Makefile`、`config`、`mrbgems_config`には触れません。このビルドは、いつも、自分でダウンロードしたnginxのソースとシステムのOpenSSLでビルドする静的モジュールです。そのため、スクリプトは`BUILD_DYNAMIC_MODULE`、`NGINX_SRC_ENV`、`OPENSSL_SRC_VERSION`を無視します。nginxのソースは`BUILD_DIR/tree/build/`にダウンロードします。nginx.orgに届かないときは、`AGENTS.md`に書いてある方法で、ソースをそのディレクトリに置いてください。

サードパーティのgemは、`SOURCE_DIR`にコミットした`build_config.rb.lock`のコミットでビルドします。説明は`docs/install/README.md`の「Gem commits」にあります。`RELEASE_GEM_LOCK`が設定されていて空でないときは、その値が指すロックのコミットでビルドします。`test/soak/run.sh`と`test/perf/run.sh`は、環境の`RELEASE_GEM_LOCK`をそのまま渡します。そのため、`RELEASE_GEM_LOCK=/path/to/other.lock sh test/soak/run.sh`を実行すると、チェックアウトを変えずに別のコミットでビルドできます。ロックの無いチェックアウトでは、最初のビルドが各gemのブランチの先頭を取ります。ロックをコミットする前のチェックアウトが、これにあたります。rakeは、ビルドしたコミットを`BUILD_DIR/tree/build_config.rb.lock`に書き込みます。

後の実行では、スクリプトはコピーを更新し、変わったファイルだけをビルドし直します。

- スクリプトは、内容が違うときだけ、ファイルをコピーに書き込みます。書き込んだファイルの時刻は、`SOURCE_DIR`の時刻でなく、コピーした時刻になります。`git archive`で作ったチェックアウトのファイルは、コミットの時刻を持ちます。この時刻は前のビルドのオブジェクトより古いことがあり、そうするとmakeはそのファイルをビルドし直しません。
- `SOURCE_DIR`に無くなったファイルは、コピーから消します。
- makeは、`src/`と`dependence/`のヘッダを追いません。そのため、そのどれかが変わったときは、スクリプトがそこにある`.c`ファイルをtouchします。
- スクリプトは、ファイルを消して作り直さず、その場で上書きします。ソースが大文字と小文字を区別しないファイルシステムにあり、それをコンテナと共有することがあります。macOSのDocker Desktopがその例です。この場合、rakeはmrubyの`Rakefile`を`rakefile`として読み込みます。ファイルを消して作り直した後、同じコンテナでの2回目の実行は、`LoadError: cannot load such file -- .../rakefile`で失敗していました。

ただし、makeとrakeが気づかない変更もあります。消したソースや外したgemのオブジェクトは`libmruby.a`に残り、nginxのconfigureも再び実行されません。そこでスクリプトは、次の入力を、`BUILD_DIR/build_stamp`に記録します。

- mrubyのツリー。`SOURCE_DIR`がgitのworktreeの最上位なら、gitがそのツリーに付けたidを記録します。そうでなければ、`mruby/build`と`mruby/bin`を除いたファイルのチェックサムを記録します。この2つのディレクトリは、`test.sh`がビルドした出力です。
- `mrbgems/`の下のファイルの名前
- `build_config.rb`、`config.in`、`configure`、`Makefile.in`、`build.sh`、`nginx_version`、`fetch_source.sh`のチェックサム
- `NGX_MRUBY_CFLAGS`。スクリプトは、`test.sh`と同じように、この値をmrubyに渡します。
- nginxのconfigureのオプション
- そのビルドのgemのロック

スタンプが前のビルドのスタンプと違うと、スクリプトはmrubyとnginxを最初からビルドし、gemも新しくクローンします。ダウンロードしたnginxのソースは残します。新しいクローンが要るのは、ロックだけが変わったときです。rakeは、既にあるクローンを、fetchせずにロックのコミットでチェックアウトします。古いクローンには、そのコミットが無いことがあります。スタンプが扱わない変更の後は、`rm -rf build_soak`でビルドを手でリセットしてください。性能の比較では`build_perf`を消します。スタンプが扱わない変更には、たとえば`mruby/`の下のコミットしていない変更があります。gitがツリーに付けるidは、コミットしたときのままだからです。

## callgrindで性能を比べる

リクエストを処理する経路を変えると、どのテストも失敗しないまま、すべてのリクエストの仕事が増えることがあります。性能の比較では、プルリクエストのベースとヘッドのそれぞれで、nginxがリクエストあたりに実行する命令の数を数えます。そして、シナリオごとの変化をレポートに出します。命令の数はcallgrindの`Ir`で、ベースとヘッドはどちらもリリースのビルドです。命令の数はマシンの速さにも負荷にも左右されないので、この比較は共有のCIのランナーでも使えます。共有のランナーのスループットは30%を超えて変わり、そのことは`docs/proposals/v3-plan.md`の3.7節に書いてあります。命令の数には、キャッシュミス、分岐予測のミス、カーネルで使った時間は出ません。命令の数は、nginx、ngx_mruby、mruby、Cライブラリのユーザー空間のコードが、1つのリクエストのためにする仕事の量を表します。

### 何を測るか

HTTPでは、ソークのkeep-aliveのシナリオ、`match`、`sub_request_post`、下の「性能の比較に入れたshared dictを使うシナリオ」の`dict_*`、下のエージェントプロキシのシナリオ、下の「性能の比較に入れた最初のバイトまでのタイムアウトのシナリオ」の`peer_hook_*`と`first_byte_*`、下の「性能の比較に入れたJSONのボディの読み取りのシナリオ」の`json_read_*`、下の「性能の比較に入れたSSEのイベントフィルタのシナリオ」の`event_*`、下の「性能の比較に入れたレスポンスボディの読み取りのシナリオ」の`body_*`、下の「性能の比較に入れたJWTのシナリオ」の`jwt_*`を測ります。ソークのkeep-aliveのシナリオは`hello`、`headers`、`var`、`filter`、`sleep`、`sub_request`、`file`です。`match`は、パスを正規表現と1回マッチさせ、`$1`を出力するcontentハンドラです。`sub_request_post`は、`Nginx::Async::HTTP.sub_request`に`method:`、`body:`、`headers:`を渡すrewriteハンドラです。2つ目のserverへプロキシするlocationに、2 KBの`POST`を2つのヘッダと一緒に送ります。ソークのテストは、`SOAK_SCENARIOS`で指定したときだけ、この2つを実行します。

TCPでは`stream_sleep`を測ります。`disconnect`は測りません。

各シナリオで、`test/perf/perf.rb`はベースとヘッドを次の手順で測ります。

1. シナリオにLLMのモックがあれば、モックを起動します。nginxは、`test/soak/nginx.conf`かシナリオのテンプレートを`master_process off`に変えた設定で、`valgrind --tool=callgrind --instr-atstart=no`の下で起動します。こうすると、起動の間は計測しません。
2. レスポンスを1つ確かめてから、`PERF_WARMUP`回のリクエストまたはTCPセッションを完了します。
3. TCPでは本文とEOFを確認します。HTTPでは、ウォームアップの接続が閉じたことを`stub_status`で確認します。

   その後、`callgrind_control --instr=on`で計測を有効にします。
4. HTTPではkeep-aliveを使い、`PERF_N`回の応答を確認します。`keepalive_requests`の1000回ごとに接続し直します。

   `stream_sleep`では、接続ごとに1セッションを完了し、合計`PERF_N`回の本文とEOFを確認します。

   `jwt_*`、`http_signature`、`event_change_*`のシナリオでは、`PERF_WARMUP`と`PERF_N`の10分の1の回数だけ送ります(`test/soak/scenarios.rb`の`perf_divisor`)。レポートとCIのジョブの要約には、このシナリオのNを出力します。`report.json`では、結果ごとの`requests`がそのNです。
5. `callgrind_control --dump`でプロファイルを書き出し、nginxを止めます。

ステップ5のプロファイルは、ステップ4の処理量を記録します。起動、設定、ウォームアップ、終了は含みません。Irの合計を`PERF_N`で割ると、HTTPではリクエストあたり、TCPではセッションあたりの値になります。

別の方法として、Nと2Nのリクエストで2回実行し、その差をNで割ることもできます。この方法では3倍の数のリクエストが要り、2回の実行のばらつきも加わります。この比較では、1回の実行の計測窓を使って処理量を求めます。

callgrind_controlは、valgrindのgdbserverである`vgdb`を通してプロセスに届きます。vgdbは、nginxのワーカーのような、valgrindがforkしたプロセスを扱いません。`master_process off`では、nginxの1つのプロセスが、ワーカーと同じようにイベントループとハンドラを実行します。`epoll_wait`で待っているプロセスに割り込むためのptraceをvgdbが使えないときは、コマンドは、そのプロセスが次にコードを実行したときに動きます。そのため`perf.rb`は、コマンドが動くまで、0.2秒ごとに`/status`へリクエストを送ります。`/status`は`stub_status`です。これらのリクエストの一部はウィンドウに入ります。これまでの実行では、ウィンドウごとに2つでした。

**GCを除いたリクエストあたりのIr**は、mrubyのガベージコレクタのコストを除いた値です。除くのは、コレクタの外から`mrb_incremental_gc`、`mrb_full_gc`、`incremental_gc_run`を呼んだ呼び出しのinclusiveのコストです。そうした呼び出しは、`mrb_obj_alloc`と`mrb_obj_alloc_core`、mallocのラッパー、`GC.start`から来ます。`incremental_gc_run`は`mrb_incremental_gc`の本体です。gccが`mrb_incremental_gc`を`mrb_obj_alloc_core`にインライン展開すると、アロケータは本体を呼びます。`mrb_obj_alloc_core`は、ヒープのページを加える前に`mrb_full_gc`も呼びます(`test/perf/perf.rb`の`GC_ENTRIES`と`GC_ALLOCATORS`)。このコストは、再帰のサフィックス`'2`の無いこれらの関数について`callgrind_annotate --inclusive=yes`が出すinclusiveのコストです。ただし、`mrb_incremental_gc`が実行するフルGCは2回数えません。`perf.rb`は、この値をプロファイルの呼び出しの記録から読みます。詳しくは`parse_profile`のコメントにあります。GCは、まとまって動きます。生きているオブジェクトの数がしきい値を超えると、`mrb_obj_alloc`がコレクタを呼びます。1つのサイクルは、ルートのスキャンとマーク、その後のスイープで、数回の呼び出しになります。`hello`では、20000のリクエストで21回の呼び出しがあり、およそ2000のリクエストに1つのサイクルです。GCは合計の約6%です。リクエストあたりに確保するオブジェクトが数個増えたり減ったりする変更では、サイクルがウィンドウに対してずれます。そして合計は、1つのサイクルの一部の分だけ動きます。GCを除いた値はこのようには飛びません。

**GCと定数の参照を除いたリクエストあたりのIr**は、レポートでは`w/o GC/const`と書きます。この値は、mrubyの定数キャッシュをミスした定数の参照のコストも除きます。除くのは、`mrb_vm_const_get`自身のコストと、そこから`iv_get`を呼んだinclusiveのコストです。`iv_get`は、各クラスの表から定数を探す関数です。CIの実行のプロファイルでは、`mrb_vm_const_get`が呼ぶのはこの関数だけです。これは`test/perf/perf.rb`の`CONST_LOOKUP_CALLEES`にあります。ほかの関数への呼び出しは除かず、シナリオの行に`not subtracted: <関数> <ベース>/<ヘッド> Ir`と出します。aarch64の`auth`のプロファイルでは、callgrindは`mrb_vm_const_get`が`mrb_vm_exec'2`を呼び、その下でリクエストの大部分が動いたように示しますが、コードはそう動きません。VMはfiberと大域脱出で関数を抜け、callgrindの呼び出しのグラフはそれを追えないからです。`const_missing`のRubyのコードも、このような呼び出しになります。こうしたコストを判定の値に残しても、変更を隠すことはありません。一方、`ERROR`で止めると、aarch64で実行するタグの前の比較が止まります。

mrubyのVMの`OP_GETCONST`は、`mruby/src/vm.c`にあり、定数キャッシュをミスしたときだけ`mrb_vm_const_get`を呼びます。キャッシュのエントリーは64個で(`MRB_CONST_CACHE_SIZE`)、irepのアドレスと、irepの中のシンボルの位置のハッシュでエントリーを選びます。エントリーは、参照するメソッドのクラス1つ分の定数を持ちます。1つのクラスのメソッドで動くコードの参照がミスする理由は2つあります。

- 1つのリクエストがする2つの参照が同じエントリーを使うと、どちらもリクエストのたびにミスします。そうなるかどうかはirepを確保したアドレスで決まり、同じバイナリでも実行ごとに変わることがあります。#766では、同じベースとヘッドのコミット`ea3c5996e`と`e7140ba08`で、このジョブの2回の実行ではヘッドの`stream_sleep`がTCPのセッションごとに2回ミスし、3回目の実行ではミスしませんでした。ミスした実行では、`mrb_vm_const_get`と`iv_get`がセッションごとに671 Ir多く、GCを除いた値で+6.05%の`FAIL`になりました。コードの変更とは関係の無い`FAIL`です。ハンドラは`Nginx`を、`mrbgems/ngx_mruby_mrblib`の`Nginx::Stream::Async.sleep`は`Fiber`を参照します。どの2つの参照がエントリーを共有したかは観測していません。その後の`next`の実行では、`auth`が両方のビルドで、実行によってリクエストごとに2回か3回ミスしました。
- キャッシュ全体が消されると、その後の参照はどれも1回ミスします。`mruby/src/variable.c`の`mrb_const_set`、`mrb_const_remove`、`mrb_define_const_id`と、`mruby/src/class.c`の`mrb_include_module`、`mrb_prepend_module`がキャッシュを消します。そのため、Rubyでの定数の代入(`OP_SETCONST`、`Module#const_set`)、`Module#remove_const`、`include`、`prepend`、`extend`も消します。`mrbgems/rack-based-api`の`Rack.run`は、リクエストのたびに`Kernel.const_set`を呼びます。こうしたミスのコストは、キャッシュを消したコードの側にあり、irepのアドレスでは変わりません。

レポートは、どちらもリクエストあたりの数で出します。`const_misses`は`mrb_vm_const_get`の呼び出しの数です。`const_clears`は、上の関数と`mrb_const_cache_clear`を、それらではない関数から呼んだ数です。そのため、gccが消す処理を呼び出し元にインライン化しても数えます。aarch64では、`Module#const_set`の1回の呼び出しで、callgrindは2回と記録しました。比べるのは、1回の実行のベースとヘッドの数だけです。シナリオは、レポートの`judged`の列にある値で判定します。この値は`w/o GC/const`ですが、ヘッドがベースより多くキャッシュを消すシナリオと、ヘッドがキャッシュを消し、かつベースより多くミスするシナリオでは、定数の参照を含めた`w/o GC`になります。両方のビルドが消す処理の後に変更が参照を足すと、足した参照もリクエストのたびにミスするからです。こうして、消す処理が起こすミスを、変更のコストとして数えます。ヘッドが消さないシナリオと、ベースと同じ回数だけ消してミスが増えないシナリオは`w/o GC/const`で判定し、そのミスはアドレスの違いによるものとみなします。レポートには、合計、GCを除いた値、GCと定数の参照を除いた値を出します。別の定数がエントリーを使った後の参照だけがミスするので、参照する定数を増やす変更では、キャッシュにヒットした参照のコストは残ります。このコストは`mrb_vm_exec`の中の`OP_GETCONST`の命令です。`mrb_vm_const_get`がメモリを確保するのは`const_missing`を呼ぶときだけで、その確保でGCが動くと、そのGCは2回除かれます。

GCが動くと、残りの部分のコストも変わります。スイープが多くのブロックを解放した後は、リクエストのコードの次の`malloc`の呼び出しに時間がかかります。そのため、ウィンドウは多くのGCのサイクルにまたがる必要があります。`PERF_N=20000`では、`hello`のGCを除いたリクエストあたりのIrは11039でした。`PERF_WARMUP=7000`にしてウィンドウを5000のリクエストだけずらすと11049で、差は+0.1%でした。`PERF_N=1000`と`PERF_WARMUP=200`のウィンドウは1つのサイクルより短く、2回の実行で10726と10732になり、-2.8%でした。これが、`PERF_N`を20000に設定した理由です。

<a id="agent-proxy-scenarios-in-the-comparison"></a>

### 性能の比較に入れたエージェントプロキシのシナリオ

これらのシナリオでは、エージェントプロキシにリクエストあたりどれだけのコストがかかるかを測ります。測るのは、`test/soak/nginx.agent.conf`の設定でLLMのモックの前に置いたnginxです。LLMのモックは「LLMのモックのupstream」に、この設定はソークテストの節の「エージェントプロキシのシナリオ」にあります。Rubyを使わないシナリオは、同じ形のシナリオのベースラインです。そのため、2つの差がRubyの加えるコストになります。テーブルの最後には、`test/soak/nginx.conf`のシナリオを、各シナリオのリクエストの関数を示すために載せています。

| シナリオ | リクエストと応答 | リクエストあたりのRuby | リクエストの関数。括弧の中はリクエストあたりの呼び出しの数 |
|---|---|---|---|
| `proxy_plain_2k`, `proxy_plain_64k` | ちょうど2 KBか64 KBのMessagesのボディを`/v1/plain`へPOSTし、`proxy_pass`でモックへ送る。応答はJSONのメッセージ1つ | 無し | `ngx_http_log_request` (1) |
| `proxy_stream_plain_50`, `proxy_stream_plain_1000` | `"stream": true`を付けた2 KBのボディを`/v1/plain`へ送る。応答は50か1000のデルタのストリームで、イベントは55か1005 | 無し | `ngx_http_log_request` (1) |
| `responses_stream_plain_50`, `responses_stream_plain_1000` | `"stream": true`を付けた2 KBのResponsesのボディを`/v1/responses/plain`へ送り、`proxy_pass`でモックの`/v1/responses`へ送る。応答は、50か1000のデルタと`response.completed`のResponsesのストリームで、イベントは58か1008 | 無し | `ngx_http_log_request` (1) |
| `auth` | `proxy_plain_2k`のリクエストをサーバの`auth.agent.test`へ送る。このサーバのserver rewriteハンドラの`agent_auth.rb`が、クライアントのキーを探し、upstreamの認証情報を差し替える | ハンドラ1つ | `ngx_http_log_request` (1) |
| `route_json_2k`, `route_json_64k` | `proxy_plain_*`のリクエストを`/v1/route`へ送る。そのaccessハンドラの`agent_route.rb`が、`JSON.parse`でボディをパースし、`proxy_pass http://$agent_backend`のupstreamブロックを選んで設定する | ハンドラ1つ | `ngx_http_log_request` (1) |
| `ruby_call_1`, `ruby_call_10` | `mruby_set_code`の変数を1つか10個持ち、`return 200`で応答するlocationへのGET。upstreamは無し | 1回か10回のハンドラの呼び出し | `ngx_http_mruby_set_inline_handler` (1か10) |
| `hello`, `headers`, `var`, `filter`, `sleep`, `sub_request`, `sub_request_post`, `file`, `match` | `test/soak/nginx.conf`のlocationへのGET。`sub_request_post`と`match`のlocationは「callgrindで性能を比べる」の「何を測るか」に、ほかのlocationは「メモリのソークテスト」にある。モックは無し | ハンドラかフィルタ1つ | `ngx_mrb_start_fiber` (1) |

`test/soak/nginx.conf`のシナリオは、`ngx_mrb_start_fiber`の呼び出しを数えます。ハンドラやフィルタのRubyのコードを実行する`ngx_mrb_run`は、実行のたびにfiberを1つ始めます。ほかに`ngx_mrb_start_fiber`を呼ぶものはありません。これらのシナリオが`ngx_mrb_run`を数えないのは、callgrindがその呼び出しをどのビルドでも同じようには記録しないからです。2026年10月4日に`next`の`45c9e52`をaarch64でビルドしたものでは、callgrindは、リクエストごとに`ngx_mrb_run`の2つ目の呼び出しを記録しました。`filter`では、`ngx_mrb_run`から`ngx_mrb_run'2`への呼び出しとして記録し、この呼び出しは1回と数えます。ほかの6つのシナリオでは、`ngx_mrb_http_get_module_ctx.part.0`から`ngx_mrb_run'2`への呼び出しとして記録しました。`ngx_mrb_http_get_module_ctx`は`ngx_mrb_run`を呼ばないにもかかわらず、そう記録しました。そのため、6つのシナリオのウィンドウにはリクエストごとに2回の呼び出しが入り、チェックに失敗しました。`ngx_mrb_start_fiber`の呼び出しは、7つのすべてで、リクエストごとに1回と記録しました。CIのランナーで動かしたx86_64のビルドと同じです。

upstreamのあるシナリオは、`ngx_http_log_request`の呼び出しを数えます。nginxは、Rubyの有無にかかわらず、終えるリクエストごとにこの関数を1回呼びます。サブリクエストについては、`log_subrequest on`のときだけ呼びます。Rubyを使わないシナリオには、数える`ngx_mrb_start_fiber`の呼び出しがありません。そこで、upstreamのあるシナリオは、どれも同じこの関数を数えます。`callgrind_control`のためにnginxを起こす`/status`のリクエストも、計測を有効にした後に来たものはウィンドウの中で終わります。そのため、ウィンドウには、その数だけ多くの呼び出しが入ることがあります。これまでの実行では、ウィンドウごとに2つでした。`mruby_set_code`は、そのハンドラの末尾呼び出しを通して`ngx_mrb_run`に至ります。callgrindは、この末尾呼び出しを、いつも`ngx_mrb_run`の呼び出しとして記録するとは限りません。aarch64のビルドでは、`ruby_call_10`のリクエストあたり10回の呼び出しのうち1回が、ハンドラから`ngx_mrb_start_fiber`への呼び出しとして出て、`ruby_call_1`では1回も出ませんでした。そのため、`ruby_call_*`のシナリオは、nginxがポインタを通して呼ぶハンドラの呼び出しの回数を数えます。

リクエストあたりの数のうち4つは、テーブルの後に出力し、`report.json`に残しますが、チェックはしません。1つ目は`ruby_calls`で、`ngx_mrb_start_fiber`の呼び出しの数です。`ngx_mrb_run`はRubyのコードを実行するたびにfiberを1つ始め、ほかにこの関数を呼ぶものはありません。`test/soak/nginx.conf`のシナリオでは、ウィンドウのチェックも同じ呼び出しを数えます。2つ目は`non_buffered_calls`で、バッファしないレスポンスを中継する`ngx_http_upstream_process_non_buffered_request`の呼び出しの数です。nginxは、upstreamの接続が読めるようになったときと、クライアントの接続に書けるようになったときに、この関数を呼びます。1回の呼び出しで、nginxは`recv()`がブロックするところまでupstreamから読み、読んだものをクライアントへ書きます。一度に読むのは、最大で`proxy_buffer_size`の4kです。そのため、この数は4kずつ読んだ回数ではありません。1つのレスポンスに何回の呼び出しがかかるかは、各呼び出しのときにレスポンスのどれだけが届いていたかで決まります。この数は、ビルドとマシンでも違います。`proxy_plain_*`、`auth`、`route_json_*`では、aarch64のコンテナでリクエストあたり2.00回、x86_64のCIのランナーで1.00回でした。3つ目と4つ目は`const_misses`と`const_clears`で、mrubyの定数キャッシュをミスした数と、キャッシュを消した数です。「何を測るか」を参照してください。どちらかのビルドが定数を参照したときは、行に、両方のビルドの定数の参照のリクエストあたりのIr(`const lookups <ベース>/<ヘッド> Ir`)と、除かなかった`mrb_vm_const_get`の呼び出しも、あわせて出します。

呼び出しのたびにIrがかかります。aarch64で`PERF_N=2000`の`proxy_stream_plain_50`を、モックの書き方を3通りに変えて測りました。ストリームを1回で書く場合、イベントごとに1回書く場合、イベントごとに1 msずつ空けて1回書く場合です。リクエストあたりの呼び出しは3.00、4.96、109.99回で、リクエストあたりのコストは52270、54255、142740 Irでした。1つ目と2つ目の差からは呼び出しあたり約1010 Ir、1つ目と3つ目の差からは約850 Irになります。2つのビルドを比べるとき、呼び出しの数が違うシナリオのレポートの行には、その差だけで生じるIrを出します。このIrは呼び出しあたり1000 Irとして計算し、ベースのGCを除いた値に対する割合で示します。1000は`NON_BUFFERED_CALL_IR`の値です。その割合が`PERF_WARN_PERCENT`の半分以上なら、その行には、シナリオの変化はレスポンスが届いたタイミングから来たのかもしれないと書きます。`proxy_stream_plain_50`では、呼び出しがリクエストあたり約2回増えると`WARN`に、約3回増えると`FAIL`に届きます。「しきい値とキャリブレーション」では、ビルドの入力を変えない変更を測りました。そこでは、1回の実行のベースとヘッドの間で、このシナリオの呼び出しはリクエストあたり0.01から0.25回違いました。

2つのビルドで`const_misses`が違うシナリオの行には、それらの定数の参照のIrを示します。このIrは推定ではなく、各ビルドで測った値です。ベースのGCと定数の参照を除いた値に対する割合も示し、判定に使わないことを「not judged」と書きます。割合が`PERF_WARN_PERCENT`の半分以上なら、ヘッドで定数キャッシュをミスする参照が増えたか減ったかを書きます。たとえば、#766の`FAIL`の実行の`stream_sleep`は、`const_misses 0.00/2.00 (const_misses +2.00 per request: +671 Ir, +5.86% of base w/o GC/const, not judged; more constant lookups of head miss the constant cache of mruby)`になります。ヘッドがキャッシュを消さないなら、この注記は、ヘッドでirepのアドレスが変わり、キャッシュの別のエントリーを使ったことを示します。判定は変えず、2回目の実行も要りません。ヘッドのほうが多くキャッシュを消すときと、ヘッドが消してミスが増えたときは、行の終わりに`head clears the constant cache of mruby more often: judged w/o GC`か`head clears the constant cache of mruby and misses more lookups: judged w/o GC`と出し、ミスを含めた値で判定します。

最初の測定は2026年10月4日です。このチェックアウトのヘッドのビルドで、`test/perf/perf.rb`を1回実行しました。ヘッドは、`next`の`f62880c`にハーネスを加えたものです。環境は、aarch64のコンテナの中のUbuntu 22.04で、gcc 11、valgrind 3.18.1、nginx 1.31.6、`PERF_N=20000`です。Hは同じ実行の`hello`の値で、リクエストあたり11856 Ir、GCを除くと11158 Irになります。

| シナリオ | リクエストあたりのIr。括弧の中はGCを除いた値 | H | リクエストあたりの`non_buffered_calls` |
|---|---|---|---|
| `proxy_plain_2k` | 21952 (21952) | 1.85 | 2.00 |
| `proxy_plain_64k` | 22264 (22264) | 1.88 | 2.00 |
| `proxy_stream_plain_50` | 54294 (54294) | 4.58 | 4.97 |
| `proxy_stream_plain_1000` | 432228 (432228) | 36.5 | 38.43 |
| `auth` | 49132 (46977) | 4.14 | 2.00 |
| `route_json_2k` | 109396 (106246) | 9.23 | 2.00 |
| `route_json_64k` | 1603842 (1600216) | 135.3 | 2.00 |
| `ruby_call_1` | 11404 (10737) | 0.96 | 0 |
| `ruby_call_10` | 41541 (35237) | 3.50 | 0 |

同じ実行での、同じ形のシナリオの間の差は次のとおりです。

- `auth`から`proxy_plain_2k`を引くと、リクエストあたり27180 Irで、GCを除くと25025 Ir、2.3 Hです。これは、2回のHashの検索と3回の変数への代入をするserver rewriteハンドラ1つの分です。
- `route_json_2k`から`proxy_plain_2k`を引くと、87444 Irで、GCを除くと84294 Ir、7.4 Hです。これは、2 KBのボディをパースするaccessハンドラ1つと、変数を使う`proxy_pass`の分です。この`proxy_pass`は、upstreamブロックを名前で探します。
- `route_json_64k`から`proxy_plain_64k`を引くと、1581578 Irで、GCを除くと1577952 Ir、133 Hです。増えた62 KBのボディには、GCを除いて1 KBあたり約24100 Irかかりました。
- Rubyの呼び出しを1回増やすと、`(ruby_call_10 - ruby_call_1) / 9`で3349 Ir、GCを除くと2722 Ir、0.28 Hです。
- Rubyを使わずにストリームのイベントを1つ増やすと、`(proxy_stream_plain_1000 - proxy_stream_plain_50) / 950`で398 Irです。その実行の`non_buffered_calls`は、リクエストあたり4.97と38.43でした。

Responsesのストリームは、2026年10月19日に測りました。`next`の`a466688`をベースにし、シナリオを加えたヘッドと比べて、`test/perf/compare.sh`を1回実行しました。ベースとヘッドはどちらもリリースのビルドで、同じバイナリです。環境は、aarch64のコンテナの中のUbuntu 22.04で、gcc 11、valgrind 3.18.1、nginx 1.31.6、`PERF_N=20000`です。ベースのビルドでは、`hello`はリクエストあたり11618 Irで、GCを除くと11260 Irでした。ほかの結果は次のとおりです。

| シナリオ | リクエストあたりのIr。括弧の中はGCを除いた値 | H | リクエストあたりの`non_buffered_calls` |
|---|---|---|---|
| `proxy_stream_plain_50` | 53674 (53674) | 4.62 | 4.27 |
| `responses_stream_plain_50` | 55710 (55710) | 4.80 | 5.65 |
| `proxy_stream_plain_1000` | 433190 (433190) | 37.3 | 37.20 |
| `responses_stream_plain_1000` | 478098 (478098) | 41.2 | 59.46 |

中継するResponsesのイベントを1つ増やすと、`(responses_stream_plain_1000 - responses_stream_plain_50) / 950`で445 Irかかりました。同じ実行で、Messagesのイベントは399 Irでした。Responsesのストリームのデルタのイベントは186から189バイトで、長さが変わるのは`sequence_number`が大きくなるためです。Messagesのストリームのデルタのイベントは121バイトです。1000のデルタのストリームのボディは、Responsesでは215046バイト、Messagesでは121619バイトです。中継の関数の呼び出しは、リクエストあたりResponsesでは59.46回、Messagesでは37.20回でした。

その実行では、`proxy_stream_plain_1000`と`route_json_64k`に、ビルドごとに83秒と129秒かかりました。デフォルトのセットのシナリオは、すべて合わせて約140秒です。そのため、この2つは`DEFAULT_SCENARIOS`に入れていません。`responses_stream_plain_1000`も入れていません。これらは`PERF_SCENARIOS`で挙げてください。エージェントプロキシのほかのシナリオはデフォルトのセットに入り、測定の時間はビルドごとに約1分増えます。

<a id="性能の比較に入れた共有辞書のシナリオ"></a>

### 性能の比較に入れたshared dictを使うシナリオ

これらのシナリオは、[shared dict](../../directives/README.md#mruby_shared_dict)の操作がリクエストあたりに使う命令の数を測ります。テンプレートは`test/soak/nginx.dict.conf`です。ディレクティブを知らないnginxはこのテンプレートで起動できないので、ほかのシナリオとテンプレートを分けています。shared dictには、23から26バイトのキーを持つエントリが1000個あります。各シナリオは、表の1つ上のシナリオに処理を1つ足します。`dict_incr`だけは、`dict_lookup`に処理を足します。

| シナリオ | contentハンドラ |
|---|---|
| `dict_base` | shared dictを使わない |
| `dict_lookup` | `d = Nginx::SharedDict["perf"]` |
| `dict_get` | `dict_lookup`と、16バイトのStringの`d.get` |
| `dict_incr` | `dict_lookup`と、Integerの`d.incr` |

最初の測定は2026-11-30です。#898のヘッドのビルドを、nginx 1.31.8、Ubuntu 22.04(gcc 11、valgrind 3.18.1)、aarch64のコンテナ、`PERF_N=20000`で測りました。ディレクティブの無いベースは`n/a`でした。`dict_get`と`dict_incr`の、`dict_lookup`との差が、1回の操作の命令の数です。この差には、キーのStringのリテラルが入ります。計画の目標は0.1 H以下で、1186命令です。

| シナリオ | リクエストあたりのIr(GCを除いた値) | GCを除いた値の差 |
|---|---|---|
| `dict_base` | 11572 (10610) | - |
| `dict_lookup` | 12301 (11340) | `dict_base`から+730 |
| `dict_get` | 13822 (12350) | `dict_lookup`から+1010 |
| `dict_incr` | 13444 (12222) | `dict_lookup`から+882 |

この差は、ヒープの配置で変わります。テンプレートの`/shared_dict`のハンドラを別の内容にすると、同じバイナリで+733、+968、+731になりました。これらのシナリオは、そのlocationへリクエストを送りません。

プロファイルでは、`dict_get`の1010のうち293は2つのStringに使われます。2つのStringは、キーのリテラルと結果です。192は、ツリーの探索とキーの比較に使われます。スクリプトに`Nginx::SharedDict["perf"].get`と書くと、`dict_lookup`の分も加わり、合わせて1740命令です。`dict_lookup`のうち201は、定数`Nginx::SharedDict`を探す`mrb_const_get`です。この定数はmrubyの定数キャッシュに入りません。1つのハンドラで何度も操作するスクリプトでは、shared dictを変数に入れてください。

### 性能の比較に入れたJWTのシナリオ

`jwt_es256`と`jwt_ed25519`は、contentハンドラで[Nginx::Signature::JWT](../../class_and_method/README.md#nginxsignaturejwt)がアクセストークンを検証するリクエストを測ります(`test/soak/nginx.signature.conf`)。ドライバは、起動するときに`openssl`コマンドで鍵とトークンを1組作り、ベースとヘッドの両方に使います。このgemの無いベースは500を返すので、その行は`n/a`になります。

最初の測定は2026-12-23です。nginx 1.31.11、Ubuntu 22.04(gcc 11、OpenSSL 3.0.2、valgrind 3.18.1)、linux/arm64のコンテナで、`PERF_N=20000`で測りました。そのため、各シナリオのリクエストは2000回です。

| シナリオ | リクエストあたりのIr(GCを除いた値) | `libcrypto`の中 | nginxとmrubyとlibcの中 |
|---|---|---|---|
| `jwt_es256` | 737736(732109) | 617143 | 120594 |
| `jwt_ed25519` | 915772(910166) | 808407 | 107365 |

同じ実行で、`hello`は10954(10604)でした。命令の84%と88%は、`libcrypto`での検証です。そのため、残りの部分が3%変わっても、このシナリオには表れません。`libcrypto`はシステムのもので、ベースとヘッドで同じです。残りの部分の変化は、`ruby_call_10`とプロファイルで分かります。`libcrypto`の命令の数は、実行のたびに新しく作る鍵と署名によって変わります。`jwt_ed25519`のGCを除いた値は、4回の実行で898386から910166でした。ベースとヘッドは、同じ実行の値だけを比べてください。

回数が`PERF_N`の10分の1のとき、2つのシナリオに、ビルドごとに17秒かかります。このウィンドウは十分に長いものです。コレクタの呼び出しは、`hello`では1000リクエストに1.3回、このシナリオでは36回あり、1回のコレクションはこれだけ多い命令の中の小さな部分だからです。

### 性能の比較に入れた最初のバイトまでのタイムアウトのシナリオ

これらのシナリオは、[mruby_upstream_first_byte_timeout](../../directives/README.md#mruby_upstream_first_byte_timeout)と、upstreamのpeerへのフックが、リクエストあたりに使う命令の数を測ります。テンプレートは`test/soak/nginx.first_byte.conf`です。ディレクティブを知らないnginxはこのテンプレートで起動できないので、ほかのシナリオとテンプレートを分けています。プロキシの設定は`nginx.agent.conf`と同じです。Rubyのハンドラのあるlocationと、同じポートの2つ目のserverは無いので、単純なプロキシのリクエストが使う命令は`proxy_plain_2k`より約400少なくなります。

| シナリオ | リクエスト | location |
|---|---|---|
| `peer_hook_2k`、`peer_hook_stream_50` | `proxy_plain_2k`、`proxy_stream_plain_50`と同じ | ディレクティブは無い。設定のほかのlocationにディレクティブがある |
| `first_byte_2k`、`first_byte_stream_50` | 同じ | ディレクティブがあり、タイムアウトしない |

最初の測定は2026-11-30です。#899のベースとヘッドを、nginx 1.31.8、Ubuntu 22.04(gcc 11、valgrind 3.18.1)、aarch64のコンテナ、`PERF_N=20000`で測りました。「ディレクティブ無し」は、同じテンプレートから、ディレクティブの2行を除いたものです。ベースも、このテンプレートなら起動します。値はリクエストあたりのIrです。どのシナリオも、RubyとGCを動かしません。

| シナリオ | ベース、ディレクティブ無し | ヘッド、ディレクティブ無し | ヘッド | ベースとヘッドの差 |
|---|---|---|---|---|
| `peer_hook_2k` | 21411 | 21412 | 21457 | +46 (+0.22%) |
| `peer_hook_stream_50` | 52904 | 53390 | 53389 | +486 (+0.92%) |
| `first_byte_2k` | 21473 | 21472 | 21737 | +264 (+1.23%) |
| `first_byte_stream_50` | 52813 | 53449 | 53787 | +974 (+1.85%) |

- ディレクティブの無いlocationからupstreamへ送るリクエストでは、46命令増えます。増えるのは、`peer.init`のラッパーと、logフェーズのハンドラです。このハンドラ自身の命令は12で、この設定のすべてのリクエストで動きます。
- タイムアウトを設定したlocationのリクエストでは、264命令増えます。上のフックに、リクエストのプールから確保する構造体、`get`と`free`のラッパー、1つのタイマーの設定と削除が加わります。
- ストリームの差は、レスポンスが届いたタイミングで変わります([エージェントプロキシのシナリオ](#性能の比較に入れたエージェントプロキシのシナリオ))。リクエストあたりの`non_buffered_calls`は、ベースで4.47と4.33、ヘッドで4.80と4.85でした。1回あたり約1000命令です。ディレクティブ無しのヘッドは4.85と4.83回で、ヘッドとの差は-1と+338命令です。

### 性能の比較に入れたJSONのボディの読み取りのシナリオ

これらのシナリオは、`test/soak/nginx.agent.conf`の`/v1/json_read`で、[Nginx::Request#body_json](../../class_and_method/README.md#nginxrequestbody_jsonpath---object)を測ります。このlocationのaccessハンドラ`agent_json_read.rb`は、`r.body_json("model")`でupstreamを選びます。`agent_route.rb`が`JSON.parse`でしていることと同じです。ボディは、ちょうど2 KB、64 KB、512 KB、4 MBのMessagesのリクエストで、`MockLLM.request_body`が作ります。`json_read_2k`、`json_read_64k`、`json_read_512k`、`json_read_4m`では`"model"`が最初のキーで、同じサイズの`json_read_last_*`では`"model"`をmessagesの後に置きます。最初の呼び出しはボディ全体を確かめるので、2つの組の命令の数は同じになるはずです。デフォルトのセットには、2 KBと64 KBのシナリオが入ります。512 KBと4 MBのシナリオは、`PERF_SCENARIOS`で指定し、`PERF_N`を小さくして測ります。`PERF_N`が400のとき、4 MBのシナリオ1つに、ビルドごとに14秒かかりました。`body_json`の無いベースは500を返すので、その行は`n/a (base: unexpected response)`になります。

最初の測定は2026-12-06です。このメソッドを加えたプルリクエストのヘッドを、nginx 1.31.8、Ubuntu 22.04(gcc 11、valgrind 3.18.1)、aarch64のコンテナで測りました。2 KBと64 KBは`PERF_N=20000`、512 KBと4 MBと`route_json_64k`は`PERF_N=400`です。値は、GCを除いたリクエストあたりのIrです。

| サイズ | `proxy_plain_*` | `json_read_*` | `json_read_last_*` | `route_json_*` |
|---|---|---|---|---|
| 2 KB | 21775 | 39346 | 39403 | 98495 |
| 64 KB | 22085 | 189802 | 189862 | 1592651 |
| 512 KB | - | 1280208 | 1280124 | - |
| 4 MB | - | 10000175 | 10000055 | - |

2 KBから4 MBまで、ボディが1 KB増えるごとに約2430 Ir増えます。2 KBから64 KBまでは2427 Ir、それより上は2433 Irです。この値には、大きくなったボディを受け取るnginxの処理も入ります。`JSON.parse`は、1 KBあたり約24100 Irです。これらのボディのパディングは、1つの文字列の中のASCIIで、読み取りの処理はそこを8バイトずつ読み飛ばします。エスケープやマルチバイトの文字の多いボディでは、1 KBあたりの命令の数は増えます。

### しきい値とキャリブレーション

判定の値がベースより3%以上多いと、シナリオは`WARN`になり、5%以上多いと`FAIL`になります。3%は`PERF_WARN_PERCENT`の値で、5%は`PERF_FAIL_PERCENT`の値です。終了ステータスは、シナリオが`FAIL`のとき、測定が失敗して`ERROR`になったとき、比べたシナリオが1つも無いときに1になります。測定が失敗するのは、次のどれかがあったときです。期待しないレスポンス、`error.log`の`error`以上のレベルの行、タイムアウト、ダンプが無いこと、リクエストを含まないウィンドウです。詳しくは「CIで実行する」にあります。例外は2つで、どちらもヘッドの機能を必要とするシナリオです。1つ目は、ヘッドが通るのにベースが期待しないレスポンスを返す場合です。2つ目は、ベースがngx_mrubyのディレクティブを知らない場合です。どちらの場合も、レポートはシナリオを`n/a`と示し、実行は失敗になりません。ただし、1つ目の例外になるのは、ベースの測定でほかに何も問題が起きなかったときだけです。ベースの`error.log`には、リクエストのRubyのコードが例外を起こしたときにngx_mrubyが出す行があってもかまいません。その行は`mrb_run failed: return 500 HTTP status code to client: error: ...`で、ヘッドのRubyのメソッドやクラスを持たないベースは、`NoMethodError`や`NameError`でこの行を出します。`error`以上のレベルのほかの行があると、シナリオは`ERROR`になります。たとえば、LLMのモックが失敗してnginxが502を返したときに、nginxがログに出す`connect()`や`recv()`のエラーです。モックの問題と、1つのログにそのレベルの行が5つより多くあることも、`ERROR`になります。レポートはログごとに5行を示し、残りは読まないからです。2つ目の例外になるのは、ベースが`unknown directive "mruby_..."`を出して起動のときに止まり、ベースの問題がこれだけのときです。イベントフィルタが`change`を知らないベースが`invalid parameter "change"`を出して止まるときも同じです。ただし、どのベースも起動できるテンプレートの`nginx.conf`、`nginx.agent.conf`、`nginx.stream.conf`では、`n/a`にせず`ERROR`にします。この3つは`test/perf/perf.rb`の`BASE_TEMPLATES`です。これらのテンプレートに新しいディレクティブを書くと、そのテンプレートのすべてのシナリオが`n/a`になってしまうからです。新しいディレクティブを使うシナリオには、専用のテンプレートを作ります。ほかの理由で起動に失敗すると`ERROR`になります。

しきい値は、2026年10月3日に、ビルドの入力を変えない変更で確かめました。ビルドの入力が同じ2つのチェックアウトで、`compare.sh`を3回実行しました。チェックアウトは、`next`の`f713d4e`と、`test/`とドキュメントだけを変えるブランチです。環境は、aarch64のコンテナの中のUbuntu 22.04で、gcc 11、valgrind 3.18.1、nginx 1.31.6です。1回目の実行は両方のツリーをビルドし、残りの2回は`ONLY_RUN=1`で同じビルドをもう一度測りました。次のテーブルは、ベースに対するヘッドの変化を、合計とGCを除いた値の順に示します。

| シナリオ | ベースのリクエストあたりのIr。括弧の中はGCを除いた場合の値 | 1回目 | 2回目 | 3回目 |
|---|---|---|---|---|
| `hello` | 11736 (11039) | +0.002% / +0.003% | -0.000% / -0.000% | +0.008% / +0.008% |
| `headers` | 36002 (34025) | +0.002% / +0.002% | -0.002% / -0.002% | +0.000% / +0.000% |
| `var` | 21199 (19700) | -0.000% / -0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `filter` | 14010 (13089) | -0.002% / -0.002% | -0.002% / -0.002% | +0.002% / +0.002% |
| `sleep` | 15427 (14654) | -0.006% / -0.007% | -0.002% / -0.002% | +0.000% / +0.000% |
| `sub_request` | 48710 (47538) | -0.003% / -0.004% | -0.001% / -0.001% | -0.001% / -0.001% |
| `file` | 14009 (13075) | +0.002% / +0.002% | +0.000% / +0.000% | -0.002% / -0.002% |

最大の変化は0.008%で、リクエストあたり約1命令です。これは`WARN`の3%の300分の1より小さいので、`N`を上げる必要はありません。後の2026年10月4日の実行では、同じ2つのチェックアウトを新しくビルドし、`sub_request`が+0.076%でした。GCを除いたリクエストあたりのIrは47501と47537です。ほかのシナリオは、どれも0.011%以内でした。2つ目のサーバへプロキシする`sub_request`は、いちばん大きくばらつきます。下に書くとおり、CIのランナーでも同じです。`callgrind_control`を起こす`/status`へのリクエストは、接続を含めて約12500命令かかります。各ウィンドウには、そのうち2つのリクエストの一部が入ります。これは、いちばん小さいウィンドウである`hello`の2億3500万命令の、多くても約0.01%にあたります。

エージェントプロキシのシナリオは、2026年10月4日に、ビルドの入力を変えない変更で確かめました。2つは、同じ種類のaarch64のコンテナで測ったもので、9つのシナリオをすべて測りました。9つには、デフォルトのセットから外した2つも入ります。残りの1つは、これらのシナリオを加えたプルリクエストの`perf`ジョブで、x86_64のCIのランナーで、デフォルトのセットの7つを測りました。このジョブの実行は37152930938で、ベースは`next`の`f62880c`、ヘッドはマージコミットで、ビルドの入力は変わっていません。次のテーブルは、ベースに対するヘッドの変化を、合計とGCを除いた値の順に示します。

| シナリオ | aarch64で同じビルドを2回。`next`の`4f29b06` | aarch64の`compare.sh`。`next`の`f62880c`とプルリクエスト | x86_64のCIの実行37152930938 |
|---|---|---|---|
| `proxy_plain_2k` | +0.000% / +0.000% | +0.005% / +0.005% | +0.000% / +0.000% |
| `proxy_plain_64k` | +0.005% / +0.005% | +0.009% / +0.009% | -0.110% / -0.110% |
| `proxy_stream_plain_50` | +0.042% / +0.042% | +0.023% / +0.023% | -0.063% / -0.063% |
| `proxy_stream_plain_1000` | +0.004% / +0.004% | +0.007% / +0.007% | 実行していない |
| `auth` | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `route_json_2k` | +0.000% / +0.000% | +0.000% / +0.000% | -0.000% / -0.000% |
| `route_json_64k` | +0.000% / +0.000% | +0.000% / +0.000% | 実行していない |
| `ruby_call_1` | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `ruby_call_10` | +0.003% / +0.004% | +0.000% / +0.000% | +0.000% / +0.000% |

upstreamのあるシナリオがいちばん大きくばらつき、`non_buffered_calls`では、そのばらつきの一部しか説明できません。aarch64では、`proxy_stream_plain_50`が最大で0.042%動きました。このときの呼び出しは、ベースとヘッドでリクエストあたり5.01と5.02でした。CIのランナーでは、`proxy_plain_64k`が-0.110%動きました。リクエストあたりのIrは22530と22506で、呼び出しは両方のビルドで1.00でした。`proxy_stream_plain_50`は-0.063%動き、その間に呼び出しは4.86から4.94に増えました。この増加だけで約0.14%増えるはずです。同じジョブの2回目の実行は37156005549で、そのプルリクエストのレビューを反映したコミットで動きました。このときもビルドの入力は変わっていません。この実行では、`proxy_plain_64k`が+0.30%でした。リクエストあたりのIrは22564と22630で、呼び出しは両方のビルドで1.00でした。`proxy_stream_plain_50`は+0.39%で、その間に呼び出しは4.92から5.17に増え、比較はその分を+0.43%と見積もりました。ほかのシナリオは、どれも0.02%以内でした。タイミングで量が変わるほかの仕事は数えていません。たとえば、64 KBのリクエストのボディを何回で読むかです。aarch64で同じビルドを繰り返し実行したときは、GCを除いたリクエストあたりのIrが、`auth`で46797と46977で、差は0.38%でした。`route_json_2k`では106066と106246で、差は0.17%でした。しきい値が比べるのは1回の実行のベースとヘッドの間の変化で、これらの実行での最大は0.39%でした。これは`WARN`の3%の約8分の1です。ランナーでの後の実行でも、upstreamのあるシナリオは0.数%動くことがあります。これらのシナリオの変化が`WARN`に近いときは、リグレッションとみなす前に、2回目の実行と、`non_buffered_calls`の注記が要ります。

この`compare.sh`の実行では、aarch64の両方のビルドで、`test/soak/nginx.conf`の7つのシナリオがウィンドウのチェックに失敗しました。当時、これらのシナリオは`ngx_mrb_run`を数えていて、callgrindはその呼び出しをリクエストごとに2回記録しました。詳しくは「性能の比較に入れたエージェントプロキシのシナリオ」にあります。今は`ngx_mrb_start_fiber`を数えます。2026年10月4日に、同じ種類のコンテナで、ビルドの入力を変えない変更をもう1つ測りました。`compare.sh`のベースは`next`の`45c9e52`で、ヘッドは`test/perf/`とドキュメントだけを変えるブランチです。この測定では、両方のビルドで、7つのシナリオの各ウィンドウに`ngx_mrb_start_fiber`の呼び出しがちょうど20000回ありました。デフォルトのセットのシナリオは、どれも0.017%以内で、最大は`proxy_stream_plain_50`でした。7つのシナリオは0.009%以内でした。

しきい値が働くことを確かめるために、ベースのコピーの`ngx_mrb_run`の先頭に、100回まわる空のループを入れてヘッドにしました。ループのカウンタは`volatile`です。当時の7つのシナリオは、どれもリクエストごとに`ngx_mrb_run`を1回実行します。エージェントプロキシのシナリオは後から加わりました。そのうち`proxy_*`のシナリオはRubyを実行せず、`ruby_call_10`は10回実行します。`ngx_mrb_run`のselfのコストは、どのシナリオでもリクエストあたり604命令増えました。レポートでは、`hello`が+5.47%で`FAIL`になりました。`filter`と`file`が+4.62%、`sleep`が+4.10%、`var`が+3.07%で、これらは`WARN`でした。`headers`は+1.79%、`sub_request`は+1.26%で、これらは`ok`でした。これらの割合は、604命令を各シナリオのGCを除いたリクエストあたりのIrで割った値です。`compare.sh`は1で終了しました。命令の数で言うと、3%は、`hello`ではリクエストあたり約330、`sub_request`では約1430命令です。

CIのランナーでは、`perf`ジョブを加えたプルリクエストのそのジョブが、同じく、ビルドの入力を変えない変更になります。ランナーはx86_64のubuntu-22.04で、バージョンは上と同じです。ベースは`next`の`f713d4e`で、ヘッドはマージコミットでした。このジョブを4回実行し、どの回も両方のツリーをビルドしました。1回目から3回目は、そのプルリクエストの最初のコミットでの、ジョブの実行と2回の再実行です。4回目は、ドキュメントだけを変えた2つ目のコミットで、ジョブを実行しました。

| シナリオ | ベースのリクエストあたりのIr。括弧の中はGCを除いた場合の値 | 1回目 | 2回目 | 3回目 | 4回目 |
|---|---|---|---|---|---|
| `hello` | 11669 (11006) | -0.003% / -0.004% | -0.003% / -0.003% | +0.000% / +0.000% | +0.000% / +0.000% |
| `headers` | 39424 (37267) | -0.002% / -0.002% | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `var` | 22383 (20706) | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `filter` | 14569 (13636) | +0.000% / +0.001% | +0.003% / +0.004% | +0.000% / +0.000% | +0.003% / +0.002% |
| `sleep` | 15833 (15068) | +0.006% / +0.006% | +0.000% / +0.000% | +0.001% / +0.001% | +0.002% / +0.002% |
| `sub_request` | 49996 (48854) | +0.001% / +0.001% | +0.016% / +0.016% | -0.001% / -0.001% | +0.020% / +0.021% |
| `file` | 14309 (13360) | +0.002% / +0.002% | +0.000% / +0.000% | -0.002% / -0.003% | +0.000% / +0.001% |

そのプルリクエストのレビューを反映したコミットで、このジョブをさらに2回実行しました。このときも、ビルドの入力は変わっていません。`sub_request`を除くすべてのシナリオは0.007%以内で、`sub_request`は+0.005%と-0.047%でした。`sub_request`のGCを除いたリクエストあたりのIrは、48706と48683です。2026年10月4日までの6回の実行をまとめると、次のとおりです。

- 1回の実行のベースとヘッドの間では、最大の変化は約0.05%で、`sub_request`の約23命令でした。ほかのシナリオは、どれも0.007%以内でした。
- 実行の間では、`sub_request`のGCを除いたリクエストあたりのIrは48683から48857までで、差は0.36%でした。ほかのシナリオは、どれも0.015%以内でした。

ばらつくのは、2つ目のサーバへプロキシする`sub_request`です。その1回の実行の中での最大の変化でも、`WARN`の3%の約60分の1です。ベースとヘッドは同じジョブで続けて測るので、しきい値が見るのは1回の実行の中の変化です。命令セットが違うので、数はaarch64のものと違います。x86_64では、callgrindはGCの入口の関数に再帰のサフィックスを付けません。GCを除いた値から除くコストは、ここでも、`callgrind_annotate`が出す`mrb_incremental_gc`のinclusiveのコストに等しくなります。`next`では、`ci-ok`はこのジョブを必要とします。下の「CIで実行する」を参照してください。

### 受け入れ済みの差

同梱のmrubyの次の差は、受け入れ済みです。そのため、後の比較は、この差を含んだ状態を基準に測ります。#678からは、PRのbaseの`next`はmruby 4.1を同梱します。#678は4.1.0-rc2を、#917からは4.1.0を同梱し、#917が変えたのはバージョンの文字列とリリースの日付だけです。

- mruby 4.1.0-rc2と4.0.0の差です。どちらにも#682のGCのルートのholderを入れて比べ、比較は[#678](https://github.com/matsumotory/ngx_mruby/pull/678)にあります。`auth`のGCを除いたリクエストあたりのIrは、42599から45621へ7.10%増えました。Rubyを使うシナリオでは、GCの割合も増えました。たとえば、`auth`は3.7%から13.5%に、`headers`は6.6%から20.9%になりました。ほかのシナリオは、GCを除いた値で`WARN`より下でした。
  - GCを除いた値が増えたのは、mruby 4.1のVMとコアが、同じバイトコードをより多くの命令で実行するからです。`auth`では、mruby自身の関数で、リクエストあたり約2260 Ir増えました。原因は3つあります。1つ目は2-wayのメソッドキャッシュで、リクエストごとに探索で見つけるメソッドが、4.0.0の17個から22個に増えました。2つ目は、Stringのキーで`Hash`を引くときに`obj_eql`を通ることです。3つ目は、Cのメソッドの引数のパースが、さらに分かれたことです。どれもmruby 4.1の作りで、不具合として知られているものはありません。
  - GCの割合が増えたのは、ヒープに空きのスロットが無いときの動作が変わったからです。mruby 4.1は、前回のマークで空きができていれば、ヒープのページを足す代わりにフルGCを実行します。これはmrubyのコミット`c009f1633`の変更で、小さな固定のアリーナで動くターゲットのヒープを抑えるためのものです。コミットの題は「gc: try to reclaim before growing the object heap」です。ngx_mrubyのワーカーは、1024スロットのページ2つに、生きているオブジェクトを約1100個持ちます。そのため、インクリメンタルGCが始まる前にヒープの空きが尽き、そのたびにフルGCが動きます。
  - `GC.interval_ratio`を変えても、この動作は変わりません。ヒープを大きくすると、GCの割合は0〜3%になります。大きくするには、`MRB_HEAP_PAGE_SIZE`を4096にするか、起動時に`mrb_gc_add_region()`でページを足します。しかし、多くのシナリオでGCを除いた値が増え、増え方は最大で17%でした。測定は#678にあります。#1008からは、`ngx_mrb_gc_settings()`(`src/http/ngx_http_mruby_gc_roots.h`)がこの全体のGCを止めます。ヒープは、mruby 4.0までと同じく、いっぱいになると大きくなり、前もってページを足すことはしません。#1008の、`dee9b1675`の`next`との比較(linux/arm64)では、GCの割合は、`auth`で13.4%から4.1%に、`headers`で17.3%から5.6%になり、GCを除いた値が1.4%より大きく変わったシナリオはありませんでした。ほかのGCの設定は、mrubyのデフォルトのままです。その代わりに、ワーカーが持つヒープは大きくなります。後の測定でこの設定のために性能が下がると分かったら、プルリクエストで設定を元に戻します。
- これらの差は、2026年10月31日に受け入れました。記録は#678にあります。

baseが同梱するmrubyがheadより古い比較では、このような差がまた測られます。#678より前の`next`のコミットをbaseにすると、上のmruby 4.0.0との差が出ます。タグの前に前のタグと比べるときも、baseは古くなります。その比較は、AGENTS.mdの「Design principles」にあります。v3系の最初のプレリリースの前は、baseはmruby 3.3.0を同梱する`v2.7.2`です。mruby 3.3と4.1の差を扱う行はファイルに無いので、その比較の`WARN`と`FAIL`の行は、規則のとおりオーナーに確かめます。

`test/perf/accepted.txt`には、受け入れ済みの差を1つずつ1行に書きます。行には、条件、シナリオ、判定の値の変化の許容幅を、パーセントで書きます。条件は2つあります。`mruby-version`は、各ビルドのツリーの`mruby/include/mruby/version.h`にある`MRUBY_RELEASE_MAJOR`と`MRUBY_RELEASE_MINOR`から作る`MAJOR.MINOR`を比べます。書式は、ファイルの先頭のコメントにあります。`mruby-version 4.0 4.1 auth 8`は、baseがmruby 4.0.xを、headが4.1.xを同梱するときに当てはまります。

`mruby-version`の行が当てはまるのは、両方のビルドが条件に合うときだけです。`pull-request`は下で説明します。行が当てはまると、その行が挙げるシナリオの`WARN`か`FAIL`の行のうち、許容幅に収まるものは、`ok (accepted: mruby 4.0.0→4.1.0, +8%)`と表示されます。この行は実行を失敗させず、ジョブのアノテーションのnoticeになります。許容幅を超える変化は、`WARN`か`FAIL`のままです。`report.txt`のヘッダの1行と、ジョブのサマリーのテーブルの下の1行には、両方のビルドのmrubyのバージョンと、当てはまった差を出力します。たとえば`perf: mruby: base 4.0.0, head 4.1.0; accepted differences (accepted.txt): auth up to +8% (mruby 4.0.0→4.1.0)`で、当てはまる差が無ければ`none apply`です。`perf.rb`は、測る前にこのファイルを読み、書式に合わない行があると、ファイルと行の番号を示して止まります。`--self-test`もこのファイルを確かめます。GCの割合は出力するだけで判定しないので、ファイルにはGCの割合の許容幅の行がありません。

もう1つの条件の`pull-request`は、オーナーがプルリクエストで受け入れた`FAIL`のためのものです。「CIで実行する」を参照してください。この行には、プルリクエストのベースブランチと番号を書きます。たとえば`pull-request next 812 stream_sleep 7`です。この行が当てはまるのは、そのプルリクエストの`perf`ジョブだけです。ジョブは、ベースブランチと番号を`PERF_BASE_REF`と`PERF_PULL_REQUEST`で`perf.rb`に渡します。これらを設定しないローカルの実行では、この行は当てはまりません。前のタグとの比較も同じです。当てはまった行のシナリオは`ok (accepted: pull request #812 to next, +7%)`と表示され、ヘッダの1行には`pull request #812 to next`が加わります。1つのシナリオに`pull-request`の行と`mruby-version`の行が両方当てはまるときは、`pull-request`の行を使います。この行は、マージした後も記録としてファイルに残します。ほかのプルリクエストの比較には当てはまりません。

`master`の`test/perf/accepted.txt`も同じ書式で、まだ行がありません。`master`の`pull-request`の行には`master`を書きます。たとえば`pull-request master 812 auth 7`です。`master`が同梱するmruby 3.3.0には、定数のキャッシュがありません。`OP_GETCONST`は、参照のたびに`mrb_vm_const_get`を呼びます。`master`の`mruby/src/vm.c`にある処理です。そのため、定数の参照のコストは、irepを割り当てた場所では変わりません。`master`は、GCを除き、定数の参照を含めた値で判定し、レポートに`const_misses`と`const_clears`を出力しません。

### 実行する

PRが測るバイナリの入力か測定を変え、`perf`が`true`になるときは、作者がPRをreadyにする前に、baseとの比較を手元で流し、レポートをPRの本文に引用します。[AGENTS.md](../../../AGENTS.md)の「Design principles」を参照してください。その後、[CIで実行する](#ciで実行する)の`perf`ジョブが、同じ比較をrunnerでもう一度流します。

ドライバには、CRuby 3.0以降と、`callgrind_control`とその補助の`vgdb`を持つvalgrindが要ります。`callgrind_control`と`vgdb`はLinuxで動きます。これらが無いと、`perf.rb`はすぐに止まります。macOSでは、Linuxのコンテナの中で実行してください。このチェックアウトを`origin/next`とコンテナの中で比べるには、次の1つのコマンドを実行します。

```console
$ rm -rf build_perf/base-src && git archive --prefix=build_perf/base-src/ origin/next | tar -x && docker run --rm -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates zlib1g-dev libpcre3-dev libssl-dev valgrind >/dev/null && sh test/perf/compare.sh build_perf/base-src'
```

Linuxでは、次のように実行します。

```console
$ sh test/perf/compare.sh build_perf/base-src          # build both, then compare
$ ONLY_RUN=1 sh test/perf/compare.sh build_perf/base-src
$ ONLY_RUN=1 PERF_SCENARIOS=hello,var sh test/perf/compare.sh build_perf/base-src
$ sh test/perf/run.sh                                  # measure this checkout only
```

`compare.sh BASE_DIR [HEAD_DIR]`は、`BASE_DIR`を`build_perf/base`に、`HEAD_DIR`を`build_perf/head`にビルドします。`HEAD_DIR`のデフォルトはこのチェックアウトです。どちらのビルドでも、サードパーティのgemは、そのツリーにコミットした`build_config.rb.lock`のコミットです。そのため、gemが違うのはヘッドがロックを変えたところだけです。gemを別のコミットへ動かすプルリクエストは、マージしたときと同じく、そのコミットで測ります。ロックの無いチェックアウトは、反対側のロックを使います。ロックをコミットする前のチェックアウトがこれに当たります。ベースはヘッドのロックを、ヘッドはベースのビルドが書いたロックを使います。レポートは、コミットの違うgemの数を示し、その一覧を出します。測定に使う`test/perf/`と`test/soak/`のシナリオは、両方のビルドとも、このチェックアウトのものです。最初の実行は2つのツリーをビルドし、それぞれ数分かかります。デフォルトのHTTPシナリオの測定は、ビルドごとに約140秒かかります。CIのランナーでは139秒で、そのうち28秒が`sleep`です。`PERF_SCENARIOS`で`proxy_stream_plain_1000`と`route_json_64k`を挙げると、それぞれ約80秒と130秒が加わります。

レポートは`build_perf/report.txt`と`build_perf/report.json`に書きます。`test.sh`も12372でLLMのモックのupstreamを起動するので、同時に実行しないでください。

| 変数 | デフォルト | 意味 |
|---|---|---|
| `ONLY_RUN` | 未設定 | 設定するとビルドを飛ばす |
| `NUM_THREADS_ENV` | CPUの数の半分 | ビルドの並列数。`build.sh`へそのまま渡す |
| `PERF_SCENARIOS` | `test/perf/perf.rb`にある`DEFAULT_SCENARIOS` | カンマで区切ったシナリオの名前 |
| `PERF_N` | 20000 | 計測窓のリクエスト数またはTCPセッション数。`jwt_*`、`http_signature`、`event_change_*`のシナリオでは、この10分の1 |
| `PERF_WARMUP` | 2000 | 計測窓の前のリクエスト数またはTCPセッション数。`jwt_*`、`http_signature`、`event_change_*`のシナリオでは、この10分の1 |
| `PERF_WARN_PERCENT` | 3 | 判定の値がこの割合以上変わるとWARN |
| `PERF_FAIL_PERCENT` | 5 | この割合以上変わるとFAIL |
| `PERF_PORT_BASE` | 12370 | HTTP制御のポート。次はHTTPバックエンドかTCP測定用。3つ目はモデルAPIのモック用で、streamのGC制御には接続しない |
| `PERF_REPORT_DIR` | `build_perf` | `report.txt`と`report.json`を書くディレクトリ |
| `PERF_ACCEPTED_FILE` | `test/perf/accepted.txt` | 受け入れ済みの差を記録するファイル。空のファイルなら適用前の判定を表示 |
| `PERF_BASE_REF` | 未設定 | プルリクエストのベースブランチ。`pull-request`の行と照らし合わせる。`PERF_PULL_REQUEST`と一緒に設定する |
| `PERF_PULL_REQUEST` | 未設定 | プルリクエストの番号。`perf`ジョブは、この2つの変数を両方とも設定する |
| `PERF_REQUEST_FUNCTIONS` | `ngx_mrb_start_fiber` | `test/soak/nginx.conf`のシナリオで、リクエストごとに1回と数える関数の名前。「CIで実行する」を参照 |

### CIで実行する

`perf`ジョブは、作者がPRをreadyにする前に手元で流した比較を、runnerでもう一度流します。こうして、結果が1台のマシンだけに頼らないようにします。手元の流し方は[実行する](#実行する-1)にあります。`.github/workflows/test.yml`の`perf`ジョブは、ビルドするreadyのPRで始まります。ビルドするのは、[実行するジョブの選択](#実行するジョブの選択)で`build`が`standard`か`full`になるPRです。比べるのは、`test/ci/changes.sh`が`perf`を`true`にするときです。つまり、PRが測るバイナリの入力か測定を変えるときか、PRにラベル`perf`があるときです。ラベルはジョブが動くときに読むので、ラベルを付けてジョブを再実行すれば足ります。これらのファイルのうち`test.yml`だけを変えるPRは、ラベルがあるときだけ比べます。コードとテストのどれも変えないPRは、ラベルがあってもジョブをスキップします。バイナリの入力は、`test/build_release.sh`がコピーするものです。`src/`、`mrbgems/`、`mruby/`、`dependence/`、トップレベルのビルドのファイルの`build_config.rb`、`configure`、`config.in`、`Makefile.in`、`build.sh`、`nginx_version`と、gemのロックの`build_config.rb.lock`です。`dependence/`は、`Makefile.in`がnginxに加えるngx_devel_kitです。

測定は、`test/perf/`、`test/build_release.sh`、`test/soak/`のシナリオのファイルと、シナリオが使うほかのファイルです。`test/soak/`のシナリオのファイルは、テンプレートの`nginx.conf`と`nginx.*.conf`、`scenarios.rb`、`http_client.rb`、`tcp_client.rb`、`mock_llm.rb`、`handlers/`です。ほかのファイルは、`examples/agent-proxy/`の`nginx.conf`と`proxy.rb`と`tables.rb`、`test/t/cases/_signature_tokens.rb`です。

`master`のジョブも同じで、違いは2つです。`master`はgemのロックをコミットしないので、`master`ではロックは入力ではありません。また、`master`にはソークのジョブが無いので、`master`の`perf`ジョブは、`next`では`test/soak/run.sh`が実行するLLMのモックのチェックを最初に実行します。そのチェックは`ruby test/soak/mock_llm_test.rb`です。

`next`で`test/soak/mock_llm_test.rb`を変えると`soak`が真になり、`soak`ジョブがその検査を実行します。`master`には`soak`ジョブがないため、このファイルだけの変更ではラベル`perf`がある場合だけ実行します。

`nginx_version`を変えると、ヘッドは別のnginxでビルドされます。そのため、その`WARN`や`FAIL`には、ngx_mrubyのコストだけでなく、nginx自身のコストも入ります。ngx_mrubyのリグレッションとみなす前に、下に書くとおり、プロファイルの関数を読んでください。

プルリクエストのチェックアウトは、マージコミットの`refs/pull/N/merge`です。ジョブは、その1つ目の親であるベースブランチとマージコミットを比べます。そのため、差は、マージしたときのプルリクエストの変更になります。テーブルはジョブのサマリーにあり、その下に失敗した測定の理由があります。`WARN`、`FAIL`、`ERROR`、`n/a`のシナリオと、シナリオを1つも比べなかった実行は、アノテーションになります。ジョブは`FAIL`と`ERROR`で失敗します。測定は、次のときに失敗して`ERROR`になります。nginxが起動しないか応答しないとき、`callgrind_control`が失敗するかタイムアウトしたとき、ダンプが無いとき、`error.log`に`error`以上のレベルの行があるとき、ウィンドウがリクエストを含まないときです。ウィンドウがリクエストを含まないとは、Irが0のときか、シナリオのリクエストの関数の呼び出しが期待した数でないときです。期待する数は、`test/soak/nginx.conf`のシナリオでは、リクエストごとにちょうど1回の`ngx_mrb_start_fiber`の呼び出しです。エージェントプロキシのシナリオでは、「性能の比較に入れたエージェントプロキシのシナリオ」のテーブルにある関数と回数です。vgdbがプロセスに届かなかったときも`callgrind_control`は「OK.」と出力するので、空のウィンドウはここで見つかります。`n/a`になるのは、ベースがシナリオに期待しないレスポンスを返し、ngx_mrubyの`mrb_run failed`の行のほかに問題が無いときだけです。これは、ヘッドの機能を必要とするシナリオで起きます。性能の比較の[しきい値とキャリブレーション](#しきい値とキャリブレーション-1)を参照してください。比べるシナリオが1つも無かった実行は、失敗になります。

リクエストの関数の呼び出しは、名前で数えます。GCCが`-O2`で作る関数のコピーは、元の関数として数えます。コピーとは、`ngx_mrb_start_fiber.part.0`、`.isra.0`、`.constprop.0`、`.cold`のようなものです。あるコピーから別のコピーへの呼び出しは1回と数えます。そのため、GCCが関数を分割したりクローンしたりするようになる変更でも、ウィンドウのチェックは失敗しません。次の2種類のプルリクエストは、`test/perf/perf.rb`の`REQUEST_FUNCTIONS`に新しい名前を加え、古い名前を残す必要があります。`ngx_mrb_start_fiber`の名前を変えるプルリクエストと、Rubyの実行のfiberを始める処理を別の関数へ移すプルリクエストです。ヘッドの`perf.rb`はベースも測り、一覧にある2つの名前の間の呼び出しは1回と数えるからです。今は、GCCは`ngx_mrb_start_fiber`をインライン化できません。この関数は`ngx_http_mruby_async.c`で定義し、`ngx_http_mruby_module.c`から呼んでいるからです。コンパイラがこの関数をインライン化できるようにする変更では、プロファイルにこの関数の呼び出しが残りません。たとえば、ただ1つの呼び出し元のファイルの中でこの関数を`static`にする変更や、LTOでのビルドです。そうなると、これらのシナリオのウィンドウは、どれも呼び出しが0回になります。そのため、そうした変更では、実際の呼び出しが残る関数を一覧に挙げる必要があります。ローカルの実行では、カンマで区切った`PERF_REQUEST_FUNCTIONS`で一覧を上書きできます。`REQUEST_FUNCTION_CALLS`ではシナリオのリクエストあたりの呼び出しの数を、`SCENARIO_REQUEST_FUNCTIONS`ではシナリオの関数を、別のものに設定します。`ruby test/perf/perf.rb --self-test`は、名前の規則とプロファイルの読み方を、用意した架空のプロファイルで確かめます。ビルドもvalgrindも要りません。`compare.sh`と`run.sh`は、最初にこれを実行します。

`master`でも`next`でも、`ci-ok`はこのジョブを必要とします。そのため、`FAIL`か`ERROR`の行があると必須のチェックが失敗し、`WARN`の行では失敗しません。上のキャリブレーションのとおり、命令の数はランナーの速さで変わりません。#779から#791までの`next`へのプルリクエストで比較したこのジョブの15回の実行では、どの実行も16のシナリオがすべて`ok`でした。実行は2026年11月9日と10日で、GCを除いた最大の変化は`responses_stream_plain_50`の0.60%です。#788、#791、#794の実行のプロファイルを、定数の参照も除いて判定し直しても、すべての行が`ok`のままです。`master`では、2026年10月19日から11月24日までにマージした`master`へのプルリクエストで、このジョブの最新の実行が28回比較し、どの実行も14のシナリオがすべて`ok`でした。そのうち23本のプルリクエストは、`src/`、`mrbgems/`、`mruby/`、`build_config.rb`のどれかを変えています。どちらの向きでも最大の変化は、#822の`proxy_stream_plain_50`のGCを除いた-0.62%で、リクエストあたりのIrは57543から57186です。判定ごとにプルリクエストで何をするかは、[AGENTS.md](../../../AGENTS.md)の「Design principles」にあります。`WARN`はレビューを通じてオーナーに確かめ、`FAIL`はオーナーがプルリクエストで受け入れるまでマージしません。`ERROR`は測定の失敗なので、原因を直すか、ジョブをもう一度実行します。

オーナーが受け入れた`FAIL`を通すには、オーナーの受け入れがプルリクエストのコメントに書かれた後で、そのプルリクエストが`test/perf/accepted.txt`に1行を加えます。コメントには、実行、シナリオ、その変化を書きます。行には、条件の`pull-request`、ベースブランチ、プルリクエストの番号、シナリオ、許容幅を書きます。許容幅は、判定の値で測った変化以上のパーセントです。たとえば、+6.05%なら`pull-request next 812 stream_sleep 7`です。「受け入れ済みの差」を参照してください。この行をpushするとジョブがもう一度動き、そのシナリオは`ok (accepted: ...)`と表示されて、ジョブは成功します。後の変更で許容幅を超えると、また`FAIL`になります。どの行にも当てはまらない`FAIL`と、`ERROR`では、`ci-ok`は失敗したままです。

#766では、このジョブの2回の実行が`stream_sleep`を+6.05%の`FAIL`と測り、同じベースとヘッドのコミットでの3回目の実行は-0.01%と測りました。この差は、mrubyの定数キャッシュのミスによるものでした。判定に使う値は、今はこのミスを除きます。「何を測るか」を参照してください。それらの実行のプロファイルから判定し直すと、どちらも`ok`になります。変化は+0.19%と-0.01%で、1つ目には`const_misses`の注記が付きます。

アーティファクトの`perf-callgrind`には、レポートがあります。また、`base`と`head`のそれぞれについて、ウィンドウのプロファイル、`callgrind_control`とvalgrindの出力、nginxのログがあります。プロファイルは`callgrind/callgrind.out.<scenario>`です。変化がどこから来たかを見るには、同じシナリオの関数を両方のビルドで出力して比べます。

```console
$ callgrind_annotate --inclusive=yes build_perf/head/callgrind/callgrind.out.var | head -40
$ callgrind_annotate build_perf/base/callgrind/callgrind.out.var > base.txt
$ callgrind_annotate build_perf/head/callgrind/callgrind.out.var > head.txt
$ diff base.txt head.txt
```

数はウィンドウ全体の値です。1つのリクエストの値は、`PERF_N`で割って求めます。プロファイルは、KCachegrindやQCachegrindでも開いて読めます。


## サイトのCI

主ボタンがフラットであることは`check-cta-edges.mjs`で検査します。通常、hover、キーボードでのfocus、押下中を、英日・明暗の両方で描画します。実際のリンクに加え、buttonとsubmitの試験用要素でも、四辺の枠が内側の塗りと同じ色で、グラデーションと影が無いことを、画素と`getComputedStyle`の値で確かめます。この検査も`npm run check:ci`に含まれます。

`.github/workflows/site.yml`は、`next`へのpushごとと、`workflow_dispatch`で動き、プルリクエストでは動きません。

`master`の`site-dispatch.yml`は、`master`へのpushごとに、`next`の`site.yml`を`workflow_dispatch`で起動します。

PRをreadyにする前に、手元でサイトを検査します。デプロイ前には、マージ済みのツリーをビルドして検査します。

| ジョブ | 内容 |
|---|---|
| `build` | 新しいcloneでビルドし(`check-fresh-clone.sh`)、ネットワークを止めてもう一度ビルドし(`check-offline-build.sh`)、`master`からv2系のページをビルドします(`build-v2.mjs`)。続けて、`npm test`、`check_links.py`、`npm run check`の検査、`contrast.py`、同梱のmrubyの`mrbc`でのRubyのブロックの検査、`check-v2.mjs --no-browser`を流します。ビルドしたサイトを成果物の`site`としてアップロードし、全部のステップが通ったときだけ`github-pages`としてもアップロードします |
| `deploy` | 成果物の`github-pages`をGitHub Pagesに公開します。`next`でだけ、`build`が通った後に動きます |
| `verify-live` | 公開したサイトを読み直します。成果物のコミットと公開されたコミット、environmentのブランチの制限、下のスクリーンショットが比べるページの公開されたバイト列、HTTPSへのリダイレクト、残したGoogleの検証ファイル、公開したトップページのLighthouse、2つの組み合わせでの公開ページのスクリーンショットです。デプロイの直後は、GitHub Pagesの前にあるCDNが、前のビルドのキャッシュを返すことがあります。ページは`cache-control: max-age=600`を返すので、CDNはそのキャッシュを10分まで持ちます。リクエストの`cache-control: no-cache`もクエリ文字列も、新しいビルドには届きません。キャッシュはページごとに別なので、`/`が新しいビルドでも、`/ja/`はまだ前のビルドのことがあります。リリースの後に同じコミットをビルドし直すと、キャッシュとの違いはページに書かれたリリースだけです。そこで`check-live.mjs`は、成果物のバイト列と違うページを30秒ごとに取得し直し、全部のページが一致するか、最初の試行から600秒が過ぎるまで待ち、そのときまだ違うページがあれば失敗します。2つのスクリプトは同じページの一覧(`site/scripts/lib/live-pages.mjs`)を読むので、スクリーンショットは`check-live.mjs`が一致を確かめたページを読みます。それでもブラウザが成果物と違うページを受け取ったときは、下のとおりもう一度待ちます。`npm test`が流す`site/scripts/test-check-live.mjs`は、この待ちを手元のサーバーで確かめます |

スクリーンショットは`site/scripts/screenshots-live.mjs`が撮ります。このスクリプトは、エンジンと言語の組ごとに読み取り専用のbrowser contextを1つ作って公開ページを開き、400以上のステータスのレスポンス、ページの例外、失敗したリクエスト、止めたリクエスト、成果物と異なるHTMLのどれかがあると失敗します。GitHub Pagesは、デプロイの直後の短い間、一部のファイルに503を返します。2026-10-29から2026-11-16までの`next`の`site.yml`のうち、失敗したか流し直して成功した14回の中で、8回はこの503だけで、デプロイの1.5〜2分後に失敗しました。残りの6回は、ビルド、デプロイ、確認のジョブの準備、そのジョブがGitHubのAPIでデプロイを確かめる工程で失敗しました。8回のうち流し直した3回では、失敗の126秒、144秒、289秒後に確認を始めて200を受け取りました。最も早い回では、503は153秒以内に終わっていました。そこで、あるcontextのエラーが、サイト自身のoriginの5xxのレスポンスと、同じURLの失敗したリクエストだけのときは、スクリプトはそれらのURLをNodeから5秒ごとに取得し直し、200が返ったら、そのcontextを最初のページから1回だけ確認し直します。`check-live.mjs`が全部のページをビルドと確かめた後でも、ブラウザは成果物と違うページを受け取ることがあります。Nodeからの取得が新しいビルドを受け取った後でも、CDNがブラウザのナビゲーションに前のビルドのキャッシュを返すことがあるからです。2026-12-24までは、ヘッダーにビルドがスターの数を読んだ日付が出ていたので、日が違うビルドのページは中身が違いました。2026-12-13の`site.yml`のrun 49102662142では、`check-live.mjs`が1回目の試行で10ページ全部をビルドと確かめた後、この工程は、Chromiumが受け取った`/`が成果物と違ったために失敗し、同じジョブを流し直すと通りました。このrunからは、次の2つの仕組みのどちらで起きたのかを決められません。サイトは`vary: Accept-Encoding`を返すので、CDNはこのヘッダの値ごとに別のキャッシュを持てます。また、続けて送った2回のリクエストが、別々のキャッシュノード(`x-served-by`の値が違う)に届くことがあります。ノードが違うと、ヘッダが同じリクエストでも、別のキャッシュを受け取る可能性があります。そこで、あるcontextのエラーがこのHTMLの違いだけのとき(上の5xxがあってもなくても)は、スクリプトは、同じエンジンの新しい読み取り専用のbrowser contextで、そのcontextのページを5秒ごとに開き直します。読み込むのはHTMLだけです。全部のページが成果物のバイト列を返したら、そのcontextを1回だけ確認し直します。待ちは、Nodeではなく、確認と同じ経路(読み取り専用のcontextの`route.fetch`で、そのエンジンのナビゲーションと同じリクエストヘッダ)でページを読み直します。こうすると、どちらの仕組みで起きても、確認で受け取るものを読めます。2回目の確認はバイト列をもう一度比べるので、待ちが確認と違うキャッシュを読んだときは、この工程は通らずに失敗します。1回の実行の待ち時間は、合わせて240秒までです。ジョブの`timeout-minutes: 25`は、前の工程と合わせてこの待ちを含みます(`site.yml`のジョブのコメント)。上限までに200を返さないURLや成果物にならないページ、同じcontextの2回目の失敗、ほかの全部のエラーは、これまでと同じく、すぐにこの工程を失敗させます。スクリプトは、やり直すたびに、context、URL、ステータスか違ったHTML、待った秒数と取得の回数、1回目のエラーを表示し、`evidence.json`の`retries`にも`kind`(`status`か`html`)を付けて書きます。`--local`ではやり直しません。`npm run check:ci`が流す`site/scripts/test-screenshots-live.mjs`は、ビルドしたサイトの前にプロキシを置き、まずステータスの4つの場合を確かめます。終わる503ではやり直して通ること、続く503では上限で失敗すること、404では、単独でも同じcontextの503と一緒でも、すぐに失敗することです。続けて、ChromiumとWebKitのそれぞれで、HTMLの2つの場合を確かめます。そのエンジンの`/`への最初の3回のナビゲーションに成果物と違うHTMLを返すと、ブラウザで待ってから確認し直して通ること、違うHTMLを返し続けると上限で失敗することです。プロキシは、違うHTMLを、`text/html`を求め、そのエンジンのUser-Agentを持つリクエストにだけ返します。そのエンジンのナビゲーションはこの条件に当たり、Nodeからの取得は当たりません。そのため、run 49102662142と同じく、ナビゲーションとNodeからの取得が違うページを受け取ります。Nodeで読み直す実装では、最初の3回のナビゲーションに違うHTMLを返す場合が失敗します。

デプロイの前に、ビルドしたサイトをブラウザで検査するジョブはありません。ブラウザの検査は全部、手元の`site/`の`npm run check:ci`(`site/scripts/check-ci.sh`)で流します。`docs/`、`site/`、`examples/`を変えるプルリクエストの作者は、readyにする前にこれを流し、結果を「How was this tested」に書きます。トップページだけが使うファイルの変更では、代わりに`npm run check:home`を流します。下の1の検査と、ブラウザの検査のうちトップページのものです。対象のファイルの一覧はスクリプトにあり、ほかのファイルがあると止まります。この変更は、これを流す前にマージすることがあります(`AGENTS.md`の「The site」)。`npm run check:ci`は次を流します。

1. `build`のジョブの検査を流します。`npm run build`、v2系のページのビルド、`npm test`、gitが追跡するMarkdownのファイルへの`check_links.py`、`npm run check`、`contrast.py`、`site/DESIGN.md`の値を`tokens.css`と比べる`check-design-md.mjs`、`mrbc`でのRubyのブロックの検査、`check-v2.mjs --no-browser`です。`check-design-md.mjs`は、`site.yml`のステップにはありません。v2系のページは、`NGX_MRUBY_V2_TREE`のwork treeか、`site/generated/v2-tree`に作る`origin/master`のcloneからビルドします。`mrbc`は、`MRBC`か`mruby/build/host/bin/mrbc`を使い、どちらも無ければ、この検査を飛ばしたと最後に表示します。
2. 全部のブラウザの検査を、全ページで流します。この部分だけは、前のビルドに対して`npm run check:browser`で流せます。`check-styles.mjs`と`check-japanese-lines.mjs`を`--ja-face noto`でChromiumとWebKitで流し、`/v2/ja/`の`check-japanese-lines.mjs`、`check-copy-idle.mjs`(はじめにのページのコードブロックのコピーのボタン)、`check-home-interaction.mjs`(トップページの最初の表示からの最初の画面、読み込んだ後に1度通る光、場面を縦に並べた形、頼む文とそのカード、リンク)、`check-home-film.mjs`(トップページの、スクロールに合わせて進む絵。Chromiumで、GPUがあるときに流します。GPUが無いと何も検査せず、飛ばしたと最後に表示します)、`check-cta-edges.mjs`(トップページの白いボタンが平らなこと。縁が面と同じ色で、グラデーションと影が無いことを、何もしていないとき、ホバー、キーボードのフォーカス、押している間のそれぞれで確かめます)、v3系とv2系のページの`check-code-layout.mjs`、`check-focus.mjs`、`check-page-actions.mjs --browser`(両方の版の全部のページで、題の下のボタンが、依頼文とページのMarkdownをそのままコピーすること)、`check-language-links.mjs`、`check-lighthouse.mjs`、`check-project-badges.mjs --browser`、`check-search-identifiers.mjs`、検索も確かめる`check-v2.mjs`、`test-read-only-browser.mjs`、`screenshots.mjs`、`screenshots-live.mjs --local`、`test-screenshots-live.mjs`を流します。

`check-v2.mjs`は、ビルドしたサイトのリリースノートのページも検査します。v3系のリリースノートのページ(`/releases/vX.Y.Z/`と`/ja/releases/vX.Y.Z/`)に、その版がまだリリースされていないと伝えるバナー(`data-banner="unreleased"`)があるのは、gitのタグにその版が無いときだけです。検査は、バナーの文がページの言語の決まった文と一致すること、最新の安定版のGitHubのリリースへのリンクがあること、その版のプレリリースがあるときは最新のプレリリースのGitHubのリリースへのリンクがあることを確かめます。安定版のリンク先をサイトのノートにしないのは、そのノートがまだ`next`に無いことがあるからです。v3系とv2系のほかのページには、このバナーがあってはいけません。v3系とv2系の全部のページのサイドバーは、リリースノートを、グループのほかのページの後に、新しい版から順に並べます。リリースノートの各ページの「前へ」と「次へ」のリンクは、サイドバーで隣り合うページに進みます。

`--repo`は、タグを読むリポジトリを指定します。Chromiumの1440×900では、v3系とv2系の英語と日本語のそれぞれで、いちばん新しいリリースノート、いちばん古いリリースノート、サイドバーの先頭に近い2つのページも開きます。今のページの行がサイドバーの見える範囲にあることと、スクロールしなくても行が見えるページではサイドバーがスクロールしていないことを確かめます。`npm test`が流す`test-release-state.mjs`と`test-own-shell.mjs`は、バナーと並び順の規則を、用意した入力で検査します。

リリースノートの版にタグが無いのに、同じX.Yの、より新しい安定版にタグがあるときは、タグがそろっていないので、ビルドが止まります。`git fetch --tags`でタグを取得してください。バナーは、ビルドのときのタグから決まります。ビルドの後にタグを作っても、公開したページは、次に`site.yml`が動くまで変わりません。[docs/releases/README.md](../releases/README.md#githubのリリース)の「GitHubのリリース」を参照してください。

新しいcloneでのビルドとネットワークを止めたビルドは、`build`のジョブに残します。`site/package.json`、`site/package-lock.json`、ビルドのスクリプトを変えるプルリクエストは、この2つも手元で流します(`sh scripts/check-fresh-clone.sh`、`npm run check:offline`)。`npm test`が流す`node scripts/test-site-workflow.mjs`は、`site.yml`にプルリクエストのトリガか3つ以外のジョブが入ったときと、`build`のジョブの検査かブラウザの検査が`check-ci.sh`から抜けたときに失敗します。手元で早く回すために、`SITE_CI_PAGES`(ルートのJSONの配列)で`check-styles.mjs`、`check-focus.mjs`、`check-code-layout.mjs`を一部のページに絞れ、`SITE_CI_VERSION`(`2`か`3`)で`check-code-layout.mjs`を1つのバージョンに絞れます。絞った実行は、プルリクエストの証拠になりません。

baseで`code`か`tests`が変わると、プルリクエストの手元の実行の後に、`src/`、`test/`、`build_config.rb`(ディレクティブのテーブル、テストのケース、gem)を読むサイトの検査が落ちることがあります。マージのpushで動く`site.yml`が、デプロイの前にこれを見つけます。直しは別のプルリクエストにします。AGENTS.mdの「Review and merge」の条件2を参照してください。

`master`を`next`へマージするプルリクエストも`docs/`を変えるので、作者は、readyにする前に、そのheadの`site/`で`npm run check:ci`を流します。`master`の`docs/test/README.md`にある「The 2.x pages of the site」の検査は、この実行の代わりになりません。その検査は、v3系のページを、マージを含まない`next`のcheckoutからビルドし、マージした後のツリーからはビルドしないからです。マージで、`docs/ja/`に日本語のページがある英語のページの変更が入るときは、同じプルリクエストで日本語のページも直します。`docs/releases/README.md`がその例です。`check-japanese.mjs`が、2つのページのコードブロックを比べるからです。こうすると、マージのpushで動く`site.yml`が、マージした後のツリーの検査で止まり、サイトをデプロイできなくなることを防げます。

サイトのレイアウトと折り返しの検査(`check-styles.mjs`、`check-japanese-lines.mjs`)は、2つの組み合わせだけを測ります。PCの全画面にあたるChromiumの1440pxと、iPhoneのSafariにあたるWebKitの402pxです。`site/scripts/lib/patterns.mjs`がこの2つを持ちます。例外は、窓いっぱいの絵の上に文字が載るトップページだけです。`check-home-interaction.mjs`が、320×640pxから1920×1080pxまでの10の窓でも、ChromiumとWebKitの両方で測ります。`check-home-film.mjs`は、8つの窓で文字のコントラストを測ります。

v2系の2つの入口のページの帯にあるバッジのうち、`test`、`valgrind-nightly`、CodeQL、zizmorのworkflowのバッジはGitHubから、OpenSSF Best Practicesのバッジはbestpractices.devから読みます。これらが、サイトで唯一の、別のoriginの画像です。ライセンスのバッジはサイトのファイルです。読み取り専用のbrowser contextは`scripts/lib/read-only-browser.mjs`にあり、同じoriginへのGETだけを許します。呼び出す側は画像のURLを正確に指定でき、そのURLへのGETには、ネットワークの代わりにローカルのfixtureで答えます。`npm run check:ci`が手元で流すブラウザの検査の`check-project-badges.mjs`、`screenshots.mjs`、`screenshots-live.mjs --local`と、`check-layout-parity.mjs`は、これらのURLに`scripts/lib/project-badges.mjs`の代わりの画像で答えます。そのため、外部のサービスが遅いか止まっていても、これらの検査は止まりません。`check-project-badges.mjs`は、外部の画像を断った状態でも各トップページを開き、帯の位置と大きさが変わらないことを確かめます。本物の画像を取るのは、デプロイの後の`check-live.mjs`だけです。`check-live.mjs`は、問題を報告する前に画像ごとに3回再試行します。
