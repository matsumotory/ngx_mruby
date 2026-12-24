# v3.0.0への移行

このガイドは、スクリプト、設定、ビルドを、ngx_mruby v2系からngx_mruby v3.0.0へ移すためのものです。このガイドが扱う変更は、どれもv3.0.0のリリースノートの[更新前に確認する挙動の変更](../../releases/v3.0.0.ja.md#更新前に確認する挙動の変更)に1回ずつ書いてあります。v2系が何をしたか、v3.0.0が何をするか、何に影響するか、何をすればよいかです。このガイドは、そのエントリーのそれぞれにリンクし、手順と例を加えます。エントリーが影響するスクリプトとビルドの見つけ方、スクリプトの変更の形、結果の確かめ方です。先に、動かしているバージョンより新しいv2系のリリースのリリースノートを読んでください。リリースノートは[docs/releases](../../releases/README.md)にあります。

ngx_mruby v2系は、mruby 3.3.0を同梱しています。開発中のngx_mruby v3系は、mruby 4.1.1を同梱しています。4.1.1は、mruby 4.1のセキュリティの修正のリリースです。v3系の計画の`docs/proposals/v3-plan.md`は、7節の決定1で、mruby 4.1.0をv3系のmrubyとし、`next`が#988で4.1.1に移ったことを記録しています。`v3.0.0-alpha.5`までのプレリリースは、4.1.0-rc2を同梱しています。4.1.0-rc2と4.1.0の違いは、バージョンの文字列、リリースの日付、文書だけです。`v3.0.0-beta.1`と`v3.0.0-rc.1`は、4.1.0を同梱しています。mrubyの4.1.1のリリースノートによると、4.1.0からの変更は、メモリ安全性の不具合の修正だけです。同梱のmrubyのエントリーは、ngx_mrubyについて見つけて測った変更で、すべての変更の一覧ではありません。mruby自身が利用者に見える変更をまとめた一覧は、`mruby/`の`doc/mruby3.4.md`、`doc/mruby4.0.md`と、4.1の`NEWS.md`です。

## 手順

1. モジュールのビルドの方法を確かめます。[ビルド](#ビルド)の節を見てください。
2. v3.0.0が断るディレクティブと、より多くのlocationで動かすディレクティブを見つけて、書き換えます。手順は、[設定](#設定)の節にあります。
3. エントリーが影響するスクリプトを見つけて、書き換えます。[スクリプト](#スクリプト)の節を見てください。
4. ログのパーサとアラートの設定を更新します。[ログの監視](#ログの監視)の節を見てください。
5. mrubyのC APIを使うmrbgemやほかのCのコードをメンテナンスしているなら、そのコードを確かめます。[C拡張とmrbgems](#c拡張とmrbgems)の節を見てください。
6. 結果を確かめます。[結果を確かめる](#結果を確かめる)の節を見てください。

## ビルド

- nginx 1.30のstableか1.31のmainlineでビルドしてください。詳しくは[nginx 1.30のstableと1.31のmainlineが、サポートする最も古いバージョンになる](../../releases/v3.0.0.ja.md#nginx-130のstableと131のmainlineがサポートする最も古いバージョンになる789)にあります。CIは1.30.9と1.31.11でビルドしてテストします。サポートする最も古いバージョンは、nginxが新しいstableの系列を出す毎年4月に上がります。ngx_mrubyの`./configure`も`build.sh`も、nginxのバージョンを確かめません。2026年11月11日に`build.sh`を`--with-stream`の有無の両方で実行したところ、CIがテストしないnginx 1.28.3と1.26.3ではビルドが最後まで進み、Ubuntu 24.04のパッケージのようなnginx 1.24.0では、`src/http/ngx_http_mruby_server.c`のコンパイルが次のエラーで止まりました。

  ```
  'ngx_http_listen_opt_t' has no member named 'type'
  ```

  nginx 1.28か1.26を使い続けるときは、v2系のブランチ`v2.x`か、最新の`v2.*`のタグを使ってください。v2系は、v3.0.0の後12か月サポートします。[サポート対象のバージョン](../security/README.md#サポート対象のバージョン)を参照してください。nginx 1.24では、v2系は`--with-stream`を付けないときだけビルドできます。
- Ruby 3.0以降でビルドしてください。同梱のmrubyのビルドは、Ruby 2.xでは止まります。詳しくは[同梱のmrubyのビルドにRuby 3.0以降が要る](../../releases/v3.0.0.ja.md#同梱のmrubyのビルドにruby-30以降が要る678)にあります。`ruby --version`は、`PATH`にあるRubyのバージョンを出力します。
- OpenSSL 3.0以降でビルドしてください。`--with-openssl-src`で渡すOpenSSLも同じです。既定のビルドの`Digest`と`SecureRandom`は、ngx_mrubyのgemが定義します。このgemはOpenSSLの`EVP_MAC`と`RAND_bytes`のAPIを使うので、OpenSSL 1.1.1、LibreSSL、BoringSSLではビルドが止まります。詳しくは[`Digest`と`SecureRandom`を、OpenSSL 3.0以降が要るngx_mrubyのgemが定義する](../../releases/v3.0.0.ja.md#digestとsecurerandomをopenssl-30以降が要るngx_mrubyのgemが定義する771)にあります。`openssl version`は、`PATH`にある`openssl`のコマンドのバージョンを出力します。ビルドが使うヘッダのバージョンは、これと違うことがあります。`--with-openssl-src`を使うビルドは、渡したソースのヘッダを使います。macOSでは、`configure`がHomebrewのOpenSSLを`/opt/homebrew/opt/openssl`か`/usr/local/opt/openssl`で見つけます。ほかの場所にあるOpenSSL 3は、次の例のように、そのディレクトリをビルドに渡してください。

  ```sh
  export NGX_MRUBY_CFLAGS="-I$(brew --prefix openssl@3)/include"
  export NGX_MRUBY_LDFLAGS="-L$(brew --prefix openssl@3)/lib"
  ```

  iij/mruby-digestかmonochromegane/mruby-secure-randomを足した自前の`build_config.rb`からは、その行を消してください。既定のgemが同じgemの名前を持ちます。
- このリリースの`build_config.rb`を使うなら、モジュールをビルドし直してください。同梱のmrubyも一緒にビルドします。詳しくは[同梱のmrubyが3.3.0から4.1.1になる](../../releases/v3.0.0.ja.md#同梱のmrubyが330から411になる561-678-917-988)にあります。
- 自前の`build_config.rb`を使うなら、コアのgemを選ぶ行を見つけてください。詳しくは[自前の`build_config.rb`は、mruby 4.1のコアgemの変更に合わせる必要がある](../../releases/v3.0.0.ja.md#自前のbuild_configrbはmruby-41のコアgemの変更に合わせる必要がある561-678)にあります。

  ```sh
  grep -nE 'gembox|mruby-print|hal-posix|mruby-task|mruby-encoding|mruby-sleep|mruby-env|mruby-process|regexp|ngx_mruby_core_gems' build_config.rb
  ```

  ngx_mrubyのデフォルトのビルドが入れるコアのgemを残すには、このリリースの`build_config.rb`から`NGX_MRUBY_CORE_GEMS`と`ngx_mruby_core_gems`をコピーし、そのファイルと同じように、`conf.gembox 'full-core'`の代わりに`ngx_mruby_core_gems(conf)`を呼んでください。gemを減らすビルドでは、`NGX_MRUBY_CORE_GEMS - %w[...]`を渡します。一覧に無いgemを加えるには、[コアのgem](../install/README.md#コアのgem)に従ってください。

  mattn/mruby-onig-regexpを使うときは、次のように`mrbgems/onig-regexp-compat`も加えてください。マッチの後に`$1`や`$&`などの値を読めるようにするgemです。パスは、`build_config.rb`からの相対パスです。詳しくは[`$1`や`$&`などの特殊変数の値を、`$~`から読む](../../releases/v3.0.0.ja.md#1やなどの特殊変数の値をから読む678-1001)にあります。

  ```ruby
  conf.gem github: 'mattn/mruby-onig-regexp'
  conf.gem './mrbgems/onig-regexp-compat'
  ```
- 新しくチェックアウトしたツリーやソースのアーカイブからのビルドは、サードパーティのmrbgemsを、`build_config.rb.lock`が記録するコミットで取ってきます。詳しくは[サードパーティのmrbgemを`build_config.rb.lock`が記録するコミットでビルドする](../../releases/v3.0.0.ja.md#サードパーティのmrbgemをbuild_configrblockが記録するコミットでビルドする558)にあります。`mruby/build`を残しているツリーでは、ロックを変えたら、次のビルドの前に`mruby/build`を消してください。消さないと、クローンに新しいコミットが無いときに、rakeが`fatal: reference is not a tree`で止まります。

  ```sh
  rm -rf mruby/build
  ```

  gemを別のコミットでビルドするには、[gemのコミットとbuild_config.rb.lock](../install/README.md#gemのコミットとbuild_configrblock)に従ってください。
- デフォルトのビルドには、auto-sslのmrbgemと、それと一緒に入っていたクラスがありません。詳しくは[既定のビルドからauto-sslのmrbgemと、それに伴うクラスが無くなる](../../releases/v3.0.0.ja.md#既定のビルドからauto-sslのmrbgemとそれに伴うクラスが無くなる556)にあります。それらを使うスクリプトを探す手順は、[スクリプト](#スクリプト)の節に書いてあります。
- このリリースのどのビルドにもauto-sslのmrbgemはなく、mrubyのビルドは`NGX_MRUBY_AUTO_SSL`をもう読みません。詳しくは[auto-sslのmrbgemと`NGX_MRUBY_AUTO_SSL`が無くなる](../../releases/v3.0.0.ja.md#auto-sslのmrbgemとngx_mruby_auto_sslが無くなる640)にあります。この変数は効かないので、ビルドの環境から外してください。`Nginx::SSL::ACME`で証明書を取得しているサーバーは、アップグレードの前にnginxの[ngx_http_acme_module](https://nginx.org/en/docs/http/ngx_http_acme_module.html)、つまりnginx-acmeに移るか、v2系を使い続けてください。次のコマンドで、それを使うビルドと設定を探します。

  ```sh
  grep -rnE 'NGX_MRUBY_AUTO_SSL|auto-ssl|Nginx::SSL::ACME' /path/to/build/scripts /path/to/nginx/conf
  ```
- `./configure --with-mruby-incdir`を使うなら、ディレクトリの一覧に`<mruby_root>/build/host/include`を加えてください。詳しくは[C拡張：`mruby.h`をインクルードするソースに、生成されたヘッダが必要になる](../../releases/v3.0.0.ja.md#c拡張mrubyhをインクルードするソースに生成されたヘッダが必要になる561)にあります。
- 自前やサードパーティのmrbgemsを使っているなら、[C拡張とmrbgems](#c拡張とmrbgems)の節を見てください。

次の2つのエントリーは、このリポジトリのテストと測定のビルドについてのものです。`build.sh`によるビルドは変わりません。

- [結合テストのビルドが`Nginx::Debug`を有効にする](../../releases/v3.0.0.ja.md#結合テストのビルドがnginxdebugを有効にする751)：`test.sh`は、nginxとngx_mrubyに`NGX_MRUBY_DEBUG_STATS`を定義します。そのため、テストのビルドでは、ハンドラスクリプトから`Nginx::Debug.stats`と`Nginx::Debug.gc`を呼べます。性能の比較のフラグは変わりません。既存のテストのビルドでは、nginxの`objs/Makefile`を削除し、`ONLY_BUILD_NGX_MRUBY`を付けずに`test.sh`を実行してください。これで、nginxの設定が作り直され、カウンタを含めてコンパイルし直されます。

  ```sh
  . ./nginx_version
  rm build/${NGINX_SRC_VER}/objs/Makefile    # build_dynamic/${NGINX_SRC_VER}/objs/Makefile for a dynamic module
  sh test.sh                                 # BUILD_DYNAMIC_MODULE=1 sh test.sh for a dynamic module
  ```

  新しく作るテストのビルドには、追加の手順は要りません。
- [測定用のビルドがstreamのセッションを含む](../../releases/v3.0.0.ja.md#測定用のビルドがstreamのセッションを含む758)：`test/build_release.sh`は、測定する両方のチェックアウトを`--with-stream`付きでビルドします。ソークと性能の比較では、既定のシナリオに`stream_sleep`が加わります。これは、1ms待ってから、決まったバイト列をEOFまで返す1つのTCPのセッションです。更新した後は、`ONLY_RUN`を付けずに`test/soak/run.sh`と`test/perf/compare.sh`を流し直してください。`test/build_release.sh`のビルドのスタンプが変わるので、ソークのビルドと、性能の比較の両方のチェックアウトで、設定とビルドをやり直します。ソークは、サンプルごとに`stream_timers`と`stream_fibers`を判定して表示し、`sessions`の列を加えます。性能の比較の新しい行は、完了したTCPのセッションあたりの命令数です。結果を比べるときは、既存のHTTPの行としきい値をそのまま使ってください。

## 設定

- [1つのコンテキストに2回書いたstreamのフックを、`nginx -t`が断る](../../releases/v3.0.0.ja.md#1つのコンテキストに2回書いたstreamのフックをnginx--tが断る834)：各`stream {}`のブロックとその中の各`server {}`で、`mruby_stream`と`mruby_stream_code`を合わせて2つ以上書いていないかを探してください。各`stream {}`のブロックでは、`mruby_stream_init`と`mruby_stream_init_code`、`mruby_stream_init_worker`と`mruby_stream_init_worker_code`、`mruby_stream_exit_worker`と`mruby_stream_exit_worker_code`のそれぞれについても、2つ以上書いていないかを探してください。v2系でコードが動いていたのは後のディレクティブなので、それを残し、ほかを消してください。v3.0.0のモジュールの`nginx -t`は、2つ目のディレクティブとその行を示します。

  ```
  nginx: [emerg] "mruby_stream_code" directive is duplicated in /etc/nginx/nginx.conf:42
  ```

  `stream {}`のブロックに1つ、`server {}`に1つ書いたディレクティブは、これまでどおり使えます。そのserverは、自分のコードを動かします。ファイルを読めないstreamのディレクティブの`mrb_string(...) load failed`の行に合わせたアラートは、`mrb_file(`にも合うようにしてください。そのような行は、v3.0.0では、HTTPのディレクティブと同じく`mrb_file(PATH) open failed`になります。

- [`http`か`server`のレベル、またはlocationに書いた出力フィルタが、その下のlocationで動く](../../releases/v3.0.0.ja.md#httpかserverのレベルまたはlocationに書いた出力フィルタがその下のlocationで動く835)：フィルタのディレクティブを探し、

  ```sh
  grep -rnE 'mruby_output_(header|body)_filter' /etc/nginx
  ```

  それぞれを書いたブロックを確かめてください。`http {}`のブロックに書いたフィルタは、すべてのserverのすべてのlocationで動くようになります。`server {}`のブロックに書いたフィルタはそのserverのすべてのlocationで、`location`に書いたフィルタは入れ子のlocationとその`if`のブロックで動くようになります。ただし、同じ種類の自分のフィルタを書いたレベルでは、そのフィルタが動きます。静的なファイルやupstreamのレスポンスを含め、そこでのすべてのレスポンスでフィルタが動いてよいかを確かめ、一部のlocationだけで動かすフィルタは、それらのlocationに移してください。v2系では、こうしたフィルタはこれらのlocationでは動かず、`server {}`のブロックに書いたフィルタだけが、どのlocationにも一致しないリクエストで動いていました。

- [mrubyのヘッダフィルタだけを持ち、ボディフィルタを持たないlocationが、ファイルをメモリに読み込まない](../../releases/v3.0.0.ja.md#mrubyのヘッダフィルタだけを持ちボディフィルタを持たないlocationがファイルをメモリに読み込まない847)：変えるものはありません。レスポンスは変わりません。`mruby_output_header_filter`か`mruby_output_header_filter_code`を持ち、mrubyのボディフィルタを持たないlocationでは、静的なファイルのようにファイルを返すレスポンスについて、nginxがそのファイルを`output_buffers`のバッファへ読み込まなくなります。ボディフィルタを持たないとは、location自身のボディフィルタも、引き継いだボディフィルタも無いことです。`sendfile on`のとき、nginxは、mrubyのフィルタの無いlocationと同じように、先に読み込まずにファイルを`sendfile`で送ります。`sendfile off`のとき、カーネルTLSを使わないHTTPSの接続のとき、gzip、SSI、subのようなフィルタがレスポンスを処理するときは、何も変わりません。
- [mrubyのヘッダフィルタだけを通るHEADのレスポンスの後と、`Content-Length`の無いレスポンスでmrubyのボディフィルタを通るHEADのレスポンスの後も、接続を使える](../../releases/v3.0.0.ja.md#mrubyのヘッダフィルタだけを通るheadのレスポンスの後とcontent-lengthの無いレスポンスでmrubyのボディフィルタを通るheadのレスポンスの後も接続を使える848)：変えるものはありません。mrubyのヘッダフィルタを持ち、mrubyのボディフィルタを持たないlocationへのHEADのリクエストと、mrubyのボディフィルタを持つlocationへの、`Content-Length`の無いレスポンスになるHEADのリクエストで、nginxはヘッダの後に接続を閉じなくなります。`Content-Length`の無いレスポンスには、`autoindex`の一覧や、`Content-Length`の無いupstreamのレスポンスがあります。nginxは、再利用できる接続を次のリクエストのために開いておきます。クライアントが受け取るヘッダは変わりません。接続を意図して閉じる場合は、nginxのkeep-aliveの設定(`keepalive_timeout`、`keepalive_requests`)を使ってください。
- [mrubyの出力フィルタを通る204と304のレスポンスの後も、接続を使える](../../releases/v3.0.0.ja.md#mrubyの出力フィルタを通る204と304のレスポンスの後も接続を使える849)：変えるものはありません。mrubyのヘッダフィルタかボディフィルタを通る204と304のレスポンスで、nginxはヘッダの後に接続を閉じなくなります。こうしたレスポンスには、静的なファイルへの`If-Modified-Since`か`If-None-Match`の付いたGETにnginxが返す304と、`return 204;`の204があります。クライアントが受け取るステータスとヘッダは変わらず、ヘッダの後にボディは続きません。接続を意図して閉じる場合は、nginxのkeep-aliveの設定(`keepalive_timeout`、`keepalive_requests`)を使ってください。
- [`mruby_upstream_keepalive`のあるupstreamブロックで、`least_time header inflight`がレスポンスのヘッダを受け取るまでの時間を集計する](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveのあるupstreamブロックでleast_time-header-inflightがレスポンスのヘッダを受け取るまでの時間を集計する)：`least_time header inflight`と`mruby_upstream_keepalive`の両方がある`upstream {}`のブロックを探してください。

  ```sh
  grep -rnE 'least_time|mruby_upstream_keepalive' /etc/nginx
  ```

  `--with-http_ssl_module`付きでビルドしたnginx 1.31では、このようなブロックは、レスポンスごとにヘッダを受け取るまでの時間を集計し、nginx自身の`keepalive`と同じように、ヘッダを早く返すサーバーを優先するようになります。v2.7.17より前のv2系では、1秒後に応答するサーバーにも、すぐに応答するサーバーと同じ数のリクエストを送っていました。ヘッダまでの時間で転送先を選ばせたくないブロックは、`least_conn`のような別の方法に替えてください。
- [`mruby_upstream_keepalive`は、リクエストボディを送り切っていないupstreamの接続を保持しない](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveはリクエストボディを送り切っていないupstreamの接続を保持しない)：変えるものはありません。nginxがリクエストボディを送り切る前にupstreamが応答したとき、その接続を後続のリクエストのために保持せず、nginx自身の`keepalive`と同じように閉じます。次のリクエストは、新しい接続を開きます。v2.7.17も同じです。
- [`mruby_upstream_keepalive`は、SSL無しでビルドしたモジュールでは、閉じられない接続を保持しない](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveはssl無しでビルドしたモジュールでは閉じられない接続を保持しない)：設定で変えるものはありません。`--with-compat`付き、`--with-http_ssl_module`無しでビルドしたモジュールを、SSL付きのnginxで使うとき、`mruby_upstream_keepalive`のあるブロックの`https`のupstreamへの接続を保持しなくなります。このビルドは`ngx_ssl_shutdown`を呼べないので、接続を保持せず、閉じる処理をnginxに任せます。nginxは、リクエストごとに接続を開いて閉じます。使い回すには、`--with-http_ssl_module`付きでモジュールをビルドしてください。v2.7.17も同じです。
- [変数を展開する引数を持つ`mruby_set`と`mruby_set_code`で、ワーカープロセスが終わらず、レスポンスが返る](../../releases/v3.0.0.ja.md#変数を展開する引数を持つmruby_setとmruby_set_codeでワーカープロセスが終わらずレスポンスが返る921-923)：設定で変えるものはありません。nginx 1.31.3、1.30.4、1.30.5でモジュールをビルドする場合は、ディレクティブを探し、

  ```sh
  grep -rnE 'mruby_set(_code)?[[:space:]]' /etc/nginx
  ```

  `mruby_set $VARNAME /PATH/TO/SCRIPT.rb [cache];`か`mruby_set_code $VARNAME 'CODE';`より後に引数が続き、そのうち1つ以上が変数を展開するディレクティブがあるかを確かめてください。`mruby_set`では、そうした追加の引数が2つ以上のときが対象です。v2.7.19より前のv2系では、これらのnginxで、そのようなlocationにリクエストが来ると、メモリの配置によって、ワーカープロセスが終わるか、レスポンスが返らないかのどちらかになりました。v3.0.0ではレスポンスを返します。これ以外のnginxでは、レスポンスは同じです。
- [SSEのイベントフィルタの変数(`$mruby_event_count`など)と同じ名前の変数を設定で定義すると、`nginx -t`が失敗する](../../releases/v3.0.0.ja.md#sseのイベントフィルタの変数mruby_event_countなどと同じ名前の変数を設定で定義するとnginx--tが失敗する931)：`$mruby_event_count`、`$mruby_event_last`、`$mruby_event_first_time`、`$mruby_event_oversize`、`$mruby_event_end`(v3.0.0-rc.5以降)のどれかを定義している設定を探してください。

  ```sh
  grep -rnE '\$mruby_event_(count|last|first_time|oversize|end)' /etc/nginx
  ```

  `set`、`map`、`mruby_set`、`mruby_variable`、ほかのモジュールのディレクティブで定義している変数があれば、設定と、`Nginx::Var`でその変数を読むスクリプトで、名前を変えてください。v3.0.0のモジュールでは、そうした定義を`nginx -t`が受け付けません。

  ```
  nginx: [emerg] the duplicate "mruby_event_count" variable in /etc/nginx/nginx.conf:42
  ```

  `log_format`でこれらの変数を読むだけの設定は、イベントフィルタの値を受け取ります。
- [ローカルの導入例をループバックに限定し、モデルでモックへ振り分ける例を加える](../../releases/v3.0.0.ja.md#ローカルの導入例をループバックに限定しモデルでモックへ振り分ける例を加える672)：自分の設定で変えるものはありません。このエントリーは、開発版の`examples/start/`の導入例についてのものです。その`compose.yaml`は、ホストの全インターフェースではなく、`127.0.0.1`だけでポート8080を公開します(`127.0.0.1:8080:8080`)。この導入例は`/hello`を残し、`/v1/responses`を加えます。`/v1/responses`は、公開されているデモ用のキーを検査し、モデルに応じて、ループバックの2つのモックへ転送します。更新した`examples/start/README.md`の手順をローカルで実行してください。同梱のキーはデモ用です。モックの応答は、LLMによる生成ではなく、プロバイダとの互換性の試験やAPI形式の変換でもありません。この導入例を、公開のサービスにしないでください。

## スクリプト

ほとんどのエントリーは、検索できるメソッドの名前を挙げています。次のコマンドは、設定のスクリプトのファイルからそれらを探します。`/path/to/scripts`は、`*_handler`のディレクティブが指定するファイルのディレクトリに置き換えてください。

```sh
grep -rnE 'valid_encoding\?|allbits\?|anybits\?|nobits\?|remove_const|module_function|append_features|prepend_features|extend_object|singleton_method_added|\.(included|extended|prepended|inherited|method_added)\(|initialize_copy|respond_to_missing|respond_to\?|method_defined\?|method_missing|instance_methods|\.methods|iv_var|default_proc *=|FileTest|srand|Random\.new|Set\.new|Set\[|flatten_merge|RuntimeError|\.server *=|upstream_server *=|SystemStackError' /path/to/scripts
```

`nginx.conf`のファイルにある`*_code`のディレクティブのインラインのコードも、同じように検索してください。次の項目では、名前だけでは足りないところで何を探すかを書き、変更の例を示します。

- [`Hash#inspect`と`Hash#to_s`の形式が変わる](../../releases/v3.0.0.ja.md#hashinspectとhashto_sの形式が変わる561)：値がHashかHashのArrayになるところで`inspect`、`to_s`、`"#{...}"`、`%s`を使う`sprintf`や`format`を探してください。スクリプトやテストが比べる文字列の`=>`も探してください。

  ```ruby
  h = {"q" => "x"}
  Nginx.rputs h.to_s               # v2: {"q"=>"x"}   v3.0.0: {"q" => "x"}
  Nginx.rputs JSON.generate(h)     # {"q":"x"} on both
  ```

- [`Set#inspect`と`Set#to_s`の形式が変わり、`Set#flatten_merge`が無くなる](../../releases/v3.0.0.ja.md#setinspectとsetto_sの形式が変わりsetflatten_mergeが無くなる561)：Setについても、同じように検索してください。`set.to_a.join(",")`は、どちらのバージョンでも同じ文字列を返します。上の検索は、`flatten_merge`も見つけます。`s.flatten_merge(t)`は、`s.merge(Set.new(t).flatten)`に書き換えます。`t`がSetかArrayなら、この式はどちらのバージョンでも、v2系の`s.flatten_merge(t)`と同じSetを返します。`s.merge(t.flatten)`がそのSetを返すのは、`t`がSetのときだけです。`t`がArrayだと、`Array#flatten`は中のArrayを平坦化してSetを残し、`flatten_merge`とは逆になります。

  ```ruby
  t = [2, Set.new([3])]
  Set.new([1]).flatten_merge(t)            # v2: the Set of 1, 2 and 3   v3.0.0: NoMethodError
  Set.new([1]).merge(Set.new(t).flatten)   # the Set of 1, 2 and 3 on both
  Set.new([1]).merge(t.flatten)            # the Set of 1, 2 and a Set that holds 3, on both
  ```

- [`NoMethodError`のメッセージがレシーバのクラスを示す](../../releases/v3.0.0.ja.md#nomethoderrorのメッセージがレシーバのクラスを示す561)：`rescue NoMethodError`の近くの`message`と、スクリプトの中の`undefined method`を探してください。

  ```ruby
  e.message == "undefined method 'foo'"   # v2: true   v3.0.0: false (the message goes on with " for NilClass")
  ```

  メッセージを比べる代わりに、`NoMethodError`そのものをrescueしてください。
- [`private`と`protected`の制限が効く](../../releases/v3.0.0.ja.md#privateとprotectedの制限が効く561-678)：`self`以外のレシーバで呼んでいるものを探してください。対象は、`initialize`、`initialize_copy`、`respond_to_missing?`、`method_missing`、トップレベルで`def`で定義したメソッド、`raise`、`sprintf`、`puts`のような`Kernel`のメソッド、`private`か`protected`の下のメソッドです。ただし、ハンドラのコードでは、トップレベルで`def`で定義したメソッドはpublicのままなので、レシーバを付けた呼び出しを変える必要はありません。詳しくは[#502の構想](../../proposals/archive/handler-code-frame.md#14-what-handler-code-shares-today)の1.4節にあります。`Kernel.Integer(x)`のような`Kernel`自身に対する呼び出しは、どちらのバージョンでも動きます。`1.Integer("3")`のように、`Kernel`のメソッドを別のオブジェクトに対して呼ぶと、例外が出ます。`protected`のメソッドは、CRubyと同じく、同じクラスのメソッドの中からなら、そのクラスのオブジェクトをレシーバにして呼べます。上の検索は`instance_methods`と`methods`を見つけます。この2つはprivateのメソッドを含みません。そのような呼び出しの前に`respond_to?`で確かめても役に立ちません。`respond_to?`は、privateのメソッドにも`true`を返します。

  ```ruby
  class Router
    def call(r)
      pick(r)                  # no receiver: works on both
    end

    private

    def pick(r)
      r.uri
    end
  end

  Router.new.pick(r)           # v2: works   v3.0.0: NoMethodError
  Router.new.send(:pick, r)    # works on both

  1.Integer("3")               # v2: 3   v3.0.0: NoMethodError (private method 'Integer' called for Integer)
  Kernel.Integer("3")          # 3 on both
  Integer("3")                 # 3 on both
  ```

- [`Module#remove_const`、`#private`、`#public`、`#protected`、`#module_function`とフックがprivateになる](../../releases/v3.0.0.ja.md#moduleremove_constprivatepublicprotectedmodule_functionとフックがprivateになる561)：上の検索でほとんど見つかります。クラスやモジュールに対して呼んだ`.private(`、`.public(`、`.protected(`も探してください。たとえば、`Foo.remove_const(:X)`は`Foo.send(:remove_const, :X)`に書き換えます。
- [`append_features`、`prepend_features`、`extend_object`のオーバーライドが呼ばれなくなる](../../releases/v3.0.0.ja.md#append_featuresprepend_featuresextend_objectのオーバーライドが呼ばれなくなる561)：上の検索で見つかります。

  ```ruby
  module Plugin
    def self.append_features(base)   # v3.0.0: never called, and no error
      base.extend(ClassMethods)
      super
    end
  end

  module Plugin
    def self.included(base)          # called on both
      base.extend(ClassMethods)
    end
  end
  ```

- [`allbits?`、`anybits?`、`nobits?`が`Integer`だけのメソッドになる](../../releases/v3.0.0.ja.md#allbitsanybitsnobitsがintegerだけのメソッドになる561)：上の検索で見つかります。Floatの`x.allbits?(1)`は`x.to_i.allbits?(1)`に書き換えます。
- [`FileTest`がモジュールになる](../../releases/v3.0.0.ja.md#filetestがモジュールになる561)：上の検索で、`FileTest`が見つかります。書き換える必要があるのは、`FileTest.exist?`のようなメソッドの呼び出し以外の使い方だけになります。
- [メソッドの本体で定数に代入すると`SyntaxError`になる](../../releases/v3.0.0.ja.md#メソッドの本体で定数に代入するとsyntaxerrorになる561)：スクリプトをコンパイルすると、見つかります。[結果を確かめる](#結果を確かめる)の節を見てください。

  ```ruby syntax-error
  def setup
    Table = {}                       # v3.0.0: SyntaxError when the script is compiled
    Object.const_set(:Table, {})     # works on both
  end
  ```

- [文字列の中の`"#@ivar"`、`"#@@cvar"`、`"#$global"`が変数を展開する](../../releases/v3.0.0.ja.md#文字列の中のivarcvarglobalが変数を展開する678)：ダブルクォートの文字列、ヒアドキュメント、バッククォートのコマンドの中の`#@`と`#$`を探してください。次の検索はコメントも見つけます。見つけた行を1行ずつ読んでください。

  ```sh
  grep -rnE '#[@$]' /path/to/scripts
  ```

  ```ruby
  @id = 7
  Nginx.rputs "Ticket #@id"     # v2: Ticket #@id   v3.0.0: Ticket 7
  Nginx.rputs "Ticket \#@id"    # Ticket #@id on both
  Nginx.rputs 'Ticket #@id'     # Ticket #@id on both
  ```

- [`$1`や`$&`などの特殊変数の値を、`$~`から読む](../../releases/v3.0.0.ja.md#1やなどの特殊変数の値をから読む678-1001)：`$~`への代入、`$10`以降の参照、`$1`、`$&`、`$+`を読む`String#gsub`、`#gsub!`、`#scan`のブロックを探してください。マッチの後に変数を読むだけのスクリプトは、書き換えなくてかまいません。

  ```sh
  grep -rnE '\$~ *=[^=~]|\$[1-9][0-9]|\.(gsub!?|scan)\b' /path/to/scripts
  ```

  ```ruby
  "ab" =~ /(b)/
  $~ = nil
  Nginx.rputs $1.inspect     # v2: "b"   v3.0.0: nil

  # v2: "1a1a", the groups of the first match   v3.0.0: "1a2b"
  Nginx.rputs "a1b2".gsub(/([a-z])(\d)/) { $2 + $1 }
  ```

  これらのブロックの中で、正規表現を使うメソッドを呼ぶときは、その前にグループの値を変数に入れてください。メソッドの中のマッチで、`$1`などの値が変わるためです。この挙動はv2系と同じです。ブロックの後で使うときも、`$~`ではなく、グループの値を取っておいてください。詳しい説明と、マッチに参加しなかったグループで`$~.begin`と`$~.end`が返す値は、[リリースノートの項目](../../releases/v3.0.0.ja.md#1やなどの特殊変数の値をから読む678-1001)にあります。

- [最後のマッチと`$?`がハンドラの1回の実行に属する](../../releases/v3.0.0.ja.md#最後のマッチとがハンドラの1回の実行に属する)：自分のマッチや子プロセスが無いのに、`$~`、`$1`、`$&`、`Regexp.last_match`、`$?`を読むハンドラを探してください。`mruby_set`のハンドラの`$1`を読むcontentハンドラがその例です。文字列は、[`Nginx::Request#store`](../../class_and_method/README.md#nginxrequeststore---hash)かnginxの変数で渡してください。
- [自分自身を持つ`Array`、`Hash`、`Struct`を比べられる](../../releases/v3.0.0.ja.md#自分自身を持つarrayhashstructを比べられる678)：上の検索は`SystemStackError`を見つけます。書き換える必要があるのは、そうした比較の周りでこの例外を`rescue`するスクリプトだけです。
- [Floatの値にビット演算が無くなる](../../releases/v3.0.0.ja.md#floatの値にビット演算が無くなる561)：Floatになりうる値に使った`<<`、`>>`、`&`、`|`、`^`、`~`を探してください。Floatになりうる値は`to_f`や`Float()`の結果とFloatとの演算の結果です。v2系と同じ数を得る方法は、エントリーにあります。

  ```ruby
  x = 1.5
  x << 1                # v2: 3   v3.0.0: NoMethodError
  (x * 2).to_i          # 3, the number of v2 for x << 1
  x.to_i << 1           # 2, another number
  ```

- [`String#valid_encoding?`が既定のビルドに無くなる](../../releases/v3.0.0.ja.md#stringvalid_encodingが既定のビルドに無くなる561)：上の検索で見つかります。v2系のデフォルトの`build_config.rb`では、このメソッドは、どの文字列にも`true`を返しました。そのため、次のような確認はリクエストを拒否したことがなく、消してもかまいません。

  ```ruby
  Nginx.return Nginx::HTTP_BAD_REQUEST unless s.valid_encoding?
  ```

- [シードを与えた`Random`が別の数を返す](../../releases/v3.0.0.ja.md#シードを与えたrandomが別の数を返す561)：上の検索で`srand`と`Random.new`が見つかります。シードを与えた乱数の生成器の数を期待するテストも探してください。
- [`Hash#default_proc=`がProcでないオブジェクトに`TypeError`を出す](../../releases/v3.0.0.ja.md#hashdefault_procがprocでないオブジェクトにtypeerrorを出す561)：上の検索で見つかります。`h.default_proc = proc { |hash, key| hash[key] = [] }`のように、Procを渡してください。
- [キーワード引数を受けるブロックに、キーワード引数を付けて`yield`すると動く](../../releases/v3.0.0.ja.md#キーワード引数を受けるブロックにキーワード引数を付けてyieldすると動く561)：変えるものはありません。この場合に備えて書いた`rescue ArgumentError`には、もう到達しません。
- [ハンドラのコードで、ブロックや`for`の本体の中の`return`がコードを終える](../../releases/v3.0.0.ja.md#ハンドラのコードでブロックやforの本体の中のreturnがコードを終える561)：スクリプトで変えるものはありません。ハンドラのコードのトップレベルにあるブロックや`for`の本体の中の`return`は、もう`LocalJumpError`を起こしません。ハンドラは、コードが`return`の前に設定したレスポンスで答えます。v2系は500で答えていました。v2.7.0は、contentハンドラがそれまでに書いた出力とともに200で答えていました。`unexpected return (LocalJumpError)`のログのアラートは、この場合にはもう出ません。
- [出力なしで終わるcontentハンドラが、500でなく、空のボディの200で応答する](../../releases/v3.0.0.ja.md#出力なしで終わるcontentハンドラが500でなく空のボディの200で応答する574)：ボディを書かずに終わることがある`mruby_content_handler`と`mruby_content_handler_code`のハンドラを見てください。条件が成り立つときだけ書くハンドラ、`""`や`nil`になりうる値を`Nginx.rputs`に渡すハンドラ、レスポンスのヘッダだけを設定するハンドラ、`Nginx.return Nginx::HTTP_OK`か、201と204以外の200から299のステータスで終わるハンドラです。v3.0.0では、これらは`Content-Length: 0`とともにそのステータスで答えます。ステータスを設定していなければ200です。v2.7.1では、500で答えていました。500に頼っていたハンドラは、意図するステータスを設定してください。

  ```ruby
  body = Nginx::Request.new.headers_in["X-Answer"].to_s
  Nginx.rputs body                       # body "": v2.7.1 answers 500   v3.0.0 answers 200 with Content-Length: 0

  if body.empty?
    Nginx.return Nginx::HTTP_NOT_FOUND   # 404 on both
  else
    Nginx.rputs body
  end
  ```

- [空のボディで終わる出力のボディフィルタが、接続を閉じずにレスポンスを送る](../../releases/v3.0.0.ja.md#空のボディで終わる出力のボディフィルタが接続を閉じずにレスポンスを送る574)：変えるものはありません。`Nginx::Filter#body=`や`#output`で`""`を設定するボディフィルタや、ボディの無いレスポンスのボディを空のままにするボディフィルタは、ステータスを`Content-Length: 0`とともに送ります。v2.7.2までのv2系は、1バイトも送らずに接続を閉じていました。v2.7.3も、このレスポンスを送ります。
- [proxyのレスポンスの最後の空のバッファで、mrubyのボディフィルタが2回目に走らなくなった](../../releases/v3.0.0.ja.md#proxyのレスポンスの最後の空のバッファでmrubyのボディフィルタが2回目に走らなくなった)：変えるものはありません。対象は、空のボディにも何かを書くmrubyのボディフィルタを持つlocationで、`Content-Length`の分かるupstreamのレスポンスを返し、前のハンドラが`Nginx.rputs`か`Nginx.echo`で出力してから処理を次へ渡した場合です。このとき、フィルタは、レスポンスの最後の空のバッファで2回目に動かなくなります。そのため、レスポンスの後にバイトが続きません。`unless f.body.empty?`のような条件は、残しても外してもかまいません。v2.7.15も同じです。
- [`Nginx::Var`のアクセサが、ワーカーで最初に使われたときに`Nginx::Var`のメソッドになる](../../releases/v3.0.0.ja.md#nginxvarのアクセサがワーカーで最初に使われたときにnginxvarのメソッドになる610)：上の検索で`respond_to?`、`method_defined?`、`instance_methods`、`methods`が見つかります。そのうち、`Nginx::Var`のインスタンスか`Nginx::Var`そのものに対するものを見てください。変数についての答えは、そのワーカーが前にその名前にアクセスしたかどうかで変わるようになりました。代わりに`exist?`を使ってください。

  ```ruby
  v = Nginx::Var.new
  v.respond_to?(:request_method)   # v2: false   v3.0.0: true after the first v.request_method in the worker
  v.exist?("request_method")       # true on both
  ```

  スクリプトが`Object`や`Kernel`に定義したメソッドのうち、スクリプトが`v.NAME`で読む変数と同じ名前のものも探してください。たとえば、ハンドラのコードのトップレベルの`def`で定義したメソッドです。ワーカーに変数のアクセサができると、`v.NAME`はそのメソッドを呼ばずに変数を読みます。そのメソッドの名前を変えてください。検索は`method_missing`も見つけます。`Nginx::Var#method_missing`をラップするスクリプトは、アクセサができる名前について、最初のアクセスしか見ません。たとえば、`Nginx::Var`にprependしたモジュールの`method_missing`が`super`を呼ぶ場合です。ラッパーがしていたことは、変数を読むコードへ移してください。
- [`Nginx::Connection`、`Nginx::Server`、`Nginx::Request`が、`Nginx::Var`を呼ばずに変数を読む](../../releases/v3.0.0.ja.md#nginxconnectionnginxservernginxrequestがnginxvarを呼ばずに変数を読む610)：スクリプトが`Nginx::Var`に定義したメソッドを探してください。`class Nginx::Var`、`Nginx::Var.class_eval`、`define_method`による定義と、上の検索で見つかる`iv_var`です。`Nginx::Var`のメソッドを変えても、`Nginx::Connection#remote_ip`やエントリーにあるほかのメソッドの戻り値は、もう変わりません。代わりに、`Nginx::Connection`のような、そのメソッドを持つクラスにメソッドを定義してください。定義は、nginxが設定を読むときに1回だけ動く`mruby_init_code`に書きます。ハンドラのコードは、同じ`mrb_state`の中でリクエストのたびに動きます。そのため、ハンドラのコードに書くと、2回目の`alias_method`で`nginx_remote_ip`が新しい`remote_ip`のコピーになり、それが自分自身を呼ぶことになります。

  ```nginx
  mruby_init_code '
      class Nginx::Connection
        alias_method :nginx_remote_ip, :remote_ip
        def remote_ip
          nginx_remote_ip.delete_prefix("::ffff:")   # works on both; an IPv4 address without the IPv6 prefix
        end
      end
  ';
  ```

  `X-Real-IP`のようなリクエストヘッダの値を、`remote_ip`から返さないでください。どのクライアントでも送れる値です。前段のプロキシが知らせるアドレスは、nginxのrealipモジュールで受け取ります。`set_real_ip_from`にそのプロキシを、`real_ip_header`にヘッダの名前を書いてください。

- [`Dir`をmrubyのコアgemが定義するようになり、閉じた`Dir`が`RuntimeError`でなく`IOError`を出す](../../releases/v3.0.0.ja.md#dirをmrubyのコアgemが定義するようになり閉じたdirがruntimeerrorでなくioerrorを出す559)：上の検索で、`RuntimeError`が見つかります。そのうち、閉じることのある`Dir`か、`Dir`を閉じるブロックを付けた`Dir.open`の例外をrescueしているものを見てください。

  ```ruby
  d = Dir.open(path)
  d.close
  begin
    d.read
  rescue RuntimeError            # v2: rescued   v3.0.0: not rescued (IOError)
  end
  begin
    d.read
  rescue IOError, RuntimeError   # rescued on both
  end
  ```

- [`ENV`をmrubyのコアgemが定義するようになり、`ENV.to_hash`が無くなり、`ENV`が`Enumerable`になる](../../releases/v3.0.0.ja.md#envをmrubyのコアgemが定義するようになりenvto_hashが無くなりenvがenumerableになる766)、[`Process`をmrubyのコアgemが定義するようになり、`Process.fork`、`Kernel#fork`、`Kernel#system`が無くなる](../../releases/v3.0.0.ja.md#processをmrubyのコアgemが定義するようになりprocessforkkernelforkkernelsystemが無くなる766)、[ハンドラの中の`exit`が、ワーカープロセスを終わらせずに`SystemExit`を出す](../../releases/v3.0.0.ja.md#ハンドラの中のexitがワーカープロセスを終わらせずにsystemexitを出す766)、[引数なしの`sleep`が`ArgumentError`を出す](../../releases/v3.0.0.ja.md#引数なしのsleepがargumenterrorを出す766)、[既定のビルドが、mruby-vedisの`Vedis`とmruby-localmemcacheの`Cache`を含まなくなる](../../releases/v3.0.0.ja.md#既定のビルドがmruby-vedisのvedisとmruby-localmemcacheのcacheを含まなくなる766)：次のコマンドで、挙動の変わる呼び出しを探します。

  ```sh
  grep -rnE 'to_hash|fork|system|to_int|Status\.new|exit!|(^|[^_.])exit|sleep *($|[;)}])|Vedis|Cache\.new' /path/to/scripts
  ```

  ```ruby
  ENV.to_hash               # v3.0.0: NoMethodError
  ENV.to_h                  # v3.0.0: the Hash   v2: NoMethodError
  ENV.keys.each_with_object({}) { |k, h| h[k] = ENV[k] }   # the Hash on both
  exit                      # v2: ends the worker process   v3.0.0: SystemExit, the handler answers 500
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE              # 503 on both; the code then runs to its end
  sleep                     # v2: waits until a signal comes   v3.0.0: ArgumentError
  ```

  `fork`と`system`を使う処理は、ほかのプロセスをnginxの外で起動する形に変えてください。`Vedis`と`Cache`のデータは、Redisか自分で用意したストアに置くか、`build_config.rb`のそのgemの行のコメントを外してください。

- [`Digest`と`SecureRandom`を、OpenSSL 3.0以降が要るngx_mrubyのgemが定義する](../../releases/v3.0.0.ja.md#digestとsecurerandomをopenssl-30以降が要るngx_mrubyのgemが定義する771)：次のコマンドで、結果の変わる呼び出しを探します。見るのは、`Digest`のオブジェクトの`dup`と`clone`、`digest`か`hexdigest`を2回以上呼ぶHMACのオブジェクト、引数を渡す`urlsafe_base64`です。

  ```sh
  grep -rnE 'Digest::|\.dup|\.clone|urlsafe_base64|random_bytes' /path/to/scripts
  ```

  ```ruby
  d = Digest::SHA256.new.update("ab")
  d.dup.update("c").hexdigest   # v2: the SHA-256 of "c"   v3.0.0: the SHA-256 of "abc"
  Digest::SHA256.new.update("c").hexdigest   # the SHA-256 of "c" on both
  SecureRandom.urlsafe_base64(32).size       # v2: 22   v3.0.0: 43
  SecureRandom.urlsafe_base64.size           # 22 on both
  ```

- [`StringIO`が文字の単位で読み、`StringIO.open`が開いたオブジェクトを返し、メソッドが引数を確かめる](../../releases/v3.0.0.ja.md#stringioが文字の単位で読みstringioopenが開いたオブジェクトを返しメソッドが引数を確かめる1075)：次のコマンドで、確かめるスクリプトを探します。2026-12-16以降にビルドしたv2系は、すでに新しい挙動です。

  ```sh
  grep -rnE 'StringIO|rack\.input' /path/to/scripts
  ```

  ```ruby
  io = StringIO.new("\u3042b")
  io.getc        # before: the first byte of the character   v3.0.0: the character
  io.read(1)     # one byte on both
  StringIO.open("ab") { |s| s.read }   # before: a closed StringIO   v3.0.0: "ab"
  StringIO.new(text, "w")    # before: keeps the content of text   v3.0.0: empties it
  StringIO.new(text, "r+")   # keeps the content on both
  ```

- [`Nginx::Upstream#server=`と`Nginx::Stream::Connection#upstream_server=`が、serverにできない文字列に`ArgumentError`を出す](../../releases/v3.0.0.ja.md#nginxupstreamserverとnginxstreamconnectionupstream_serverがserverにできない文字列にargumenterrorを出す680)：上の検索は、2つのsetterと`RuntimeError`を見つけます。そのうち、setterの例外をrescueする箇所を見てください。

  ```ruby
  u = Nginx::Upstream.new "backend"
  begin
    u.server = "192.0.2.1:notaport"
  rescue RuntimeError                # v2: rescued   v3.0.0: not rescued (ArgumentError)
  end
  begin
    u.server = "192.0.2.1:notaport"
  rescue ArgumentError, RuntimeError # rescued on both
  end
  ```

- [`Nginx::Upstream#server=`が、ホスト名を名前解決せずに`ArgumentError`を出す](../../releases/v3.0.0.ja.md#nginxupstreamserverがホスト名を名前解決せずにargumenterrorを出す680)：上の検索は、このsetterを見つけます。スクリプトがsetterに渡す値を見てください。リクエストやファイルから読む値も確かめてください。

  ```ruby
  u.server = "localhost:8080"        # v2: resolved while the worker waits   v3.0.0: ArgumentError
  u.server = "127.0.0.1:8080"        # works on both
  ```

  IPv4アドレスは4つの10進数で書いてください。`127.1`も例外になります。nginxの動作中に変わらない名前は、`upstream {}`ブロックの`server`の行に書き、setterを呼ばないでください。nginxは、この名前のすべてのアドレスを使います。アドレスが2つ以上あると、`Nginx::Upstream.new`はそのupstreamに`RuntimeError`を出すので、その呼び出しも削除するか、`server`の行にIPアドレスを書いてください。解決できない名前があると、nginxは起動しません。

- [既定のビルドからauto-sslのmrbgemと、それに伴うクラスが無くなる](../../releases/v3.0.0.ja.md#既定のビルドからauto-sslのmrbgemとそれに伴うクラスが無くなる556)：次のコマンドでデフォルトのビルドに無くなった定数と`Dir`の2つのメソッドを探します。

  ```sh
  grep -rnE 'Nginx::SSL::ACME|Acme|HttpRequest|OpenSSL|PolarSSL|SimpleHttp|(^|[^:])HTTP::|Base64|Forwardable|FORWARDABLE|Tempfile|tmpdir' /path/to/scripts
  ```

  `Base64`、`Dir.tmpdir`、`Dir.mktmpdir`には、デフォルトのビルドで使える代わりがあります。

  ```ruby
  Base64.encode(s)          # v3.0.0: NameError (uninitialized constant Base64)
  [s].pack('m0')            # the same string on both
  Base64.decode(b)          # v3.0.0: NameError
  b.unpack1('m')            # the same string on both
  Dir.tmpdir                # v3.0.0: NoMethodError
  ENV['TMPDIR'] || '/tmp'   # works on both
  ```

  `Dir.mktmpdir`の代替は、[auto-sslのmrbgemと、それと一緒に入っていたクラス](../install/README.md#auto-sslのmrbgemとそれと一緒に入っていたクラス)にあります。ほかの定数に必要なgemは`conf.gem`で追加します。

- [`Nginx::Async.sleep`で待つaccessハンドラとpost_readハンドラが、待たないときと同じように終わる](../../releases/v3.0.0.ja.md#nginxasyncsleepで待つaccessハンドラとpost_readハンドラが待たないときと同じように終わる715)：`mruby_access_handler*`と`mruby_post_read_handler*`のコードで`Nginx::Async.sleep`を探してください。`satisfy any`では、sleepの後に結果なしで終わるaccessハンドラが、リクエストを許可します。拒むべきハンドラは、sleepの後にステータスを返してください。

  ```ruby
  Nginx::Async.sleep 100
  # v2: without a result, the request reached its content and the connection closed
  # v3.0.0: without a result, nginx allows the request under satisfy any
  Nginx.return Nginx::HTTP_FORBIDDEN unless allowed?   # on both: denies under satisfy all; under satisfy any nginx tries the other access handlers
  ```

- [出力を書くaccessハンドラとpost_readハンドラが、レスポンスの後にリクエストを終える](../../releases/v3.0.0.ja.md#出力を書くaccessハンドラとpost_readハンドラがレスポンスの後にリクエストを終える715)：変えるものはありません。このハンドラは1回だけ応答し、nginxは接続を保ちます。v2系はフェーズを続けて接続を閉じていました。このハンドラが出していた`header already sent`の行に対するログのアラートは、もう発生しません。
- [結果を設定しないハンドラが、前のハンドラの結果を引き継がない](../../releases/v3.0.0.ja.md#結果を設定しないハンドラが前のハンドラの結果を引き継がない715)：すべてのリクエストで`Nginx.return`を呼ぶserver rewrite、rewrite、post_read、accessのハンドラを探してください。例えば`mruby_server_rewrite_handler_code 'Nginx.return Nginx::DECLINED'`です。出力もステータスも無く終わることのある後のcontentハンドラと、`satisfy any`で結果なしで終わることのあるaccessハンドラは、この値を引き継がなくなります。先へ進むべきハンドラは、自分でその値を返してください。

  ```ruby
  # mruby_content_handler_code, on a server whose server rewrite handler returns Nginx::DECLINED
  Nginx.rputs body if body    # no body: v2 went on to the static module   v3.0.0 answers 200 with Content-Length: 0
  Nginx.return Nginx::DECLINED unless body   # goes on to the static module on both
  ```

- [`Nginx::Async.sleep`で待つ`mruby_set`のハンドラが変数を設定し、リクエストが先へ進む](../../releases/v3.0.0.ja.md#nginxasyncsleepで待つmruby_setのハンドラが変数を設定しリクエストが先へ進む715)：`mruby_set`と`mruby_set_code`で`Nginx::Async.sleep`を探してください。sleepの後に`Nginx.return`でリクエストを終えていたコードは、そのステータスを後のハンドラから返してください。例えば、変数を読むrewriteハンドラから返します。

- [結果なしで終わるrewriteハンドラとserver rewriteハンドラが、次のフェーズのハンドラへ進む](../../releases/v3.0.0.ja.md#結果なしで終わるrewriteハンドラとserver-rewriteハンドラが次のフェーズのハンドラへ進む720)：`Nginx.return`無しか`Nginx.return Nginx::OK`で終わることのある`mruby_rewrite_handler*`と`mruby_server_rewrite_handler*`のハンドラを見てください。v2系では、nginxはこのリクエストに応答せずに終えていました。v3.0.0では、リクエストはlocationのcontentへ進みます。リクエストを終えるハンドラは、意図するステータスを返してください。

  ```ruby
  # mruby_rewrite_handler_code
  Nginx::Var.new.set "backend", "a"          # no result: v2 sends no response   v3.0.0 goes on
  Nginx.return Nginx::HTTP_FORBIDDEN if deny # 403 on both
  ```

- [`Nginx::Async::HTTP.sub_request`がcontentハンドラで、`Nginx::Async.sleep`の後でも動く](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestがcontentハンドラでnginxasyncsleepの後でも動く722)：`mruby_content_handler*`のコードで、`sub_request`の周りの`RuntimeError`の`rescue`を探して削除してください。呼び出しはレスポンスを返します。

  ```ruby
  Nginx::Async.sleep 100
  res = Nginx::Async::HTTP.sub_request "/backend"   # v2.7.3: RuntimeError, 500   v3.0.0: the response
  Nginx.rputs res.body
  ```

- [`Nginx::Async::HTTP.sub_request`で待つハンドラが、コードを1回だけ実行し、待たないときと同じように終わる](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestで待つハンドラがコードを1回だけ実行し待たないときと同じように終わる722)：ほとんどのスクリプトでは、変えるものはありません。v3.0.0では、`sub_request`を呼ぶaccessハンドラとpost_readハンドラは、リクエストにつき1回だけ動きます。サブリクエストの後にコードがもう一度動くことに頼っていた処理は、サブリクエストのレスポンスを使える呼び出しの後に書いてください。

- [UDPのstreamのセッションがコードを1回だけ実行し、コードが待っている間に届いたデータグラムでは始め直さない](../../releases/v3.0.0.ja.md#udpのstreamのセッションがコードを1回だけ実行しコードが待っている間に届いたデータグラムでは始め直さない727)：`listen ... udp`のサーバーのコードで`Nginx::Stream::Async.sleep`を探してください。v3.0.0では、コードはセッションにつき1回だけ動き、sleepの間に届いたデータグラムでは始め直しません。
- [`worker_shutdown_timeout`が切れたときに待っているstreamのセッションが、そこで終わる](../../releases/v3.0.0.ja.md#worker_shutdown_timeoutが切れたときに待っているstreamのセッションがそこで終わる727)：変えるものはありません。`worker_shutdown_timeout`がある設定で、タイムアウトが切れたときにまだsleepしているstreamのセッションは、sleepの後のコードを実行せずに終わります。
- [ローカルのURIへの`Nginx.redirect`が、ハンドラが終わったときに効く](../../releases/v3.0.0.ja.md#ローカルのuriへのnginxredirectがハンドラが終わったときに効く728)：ハンドラで、パスを渡す`Nginx.redirect`を探してください。v3.0.0では、呼び出しの後のコードがリダイレクト先より先に動き、書いた出力と設定したステータスはクライアントへ送られません。そのコードが設定したレスポンスのヘッダと、変えたリクエストの引数は、リダイレクト先に届きます。

  ```ruby
  Nginx.redirect "/backend"
  Nginx.rputs "fallback"       # v2: sent with the answer of /backend   v3.0.0: not sent, warn line
  return                        # leave the handler when the code after the call should not run
  ```
- [引数の`to_s`がString以外を返すと、`Nginx.rputs`、`Nginx.echo`、`Nginx.redirect`、`Nginx::Filter#body=`が`TypeError`を出す](../../releases/v3.0.0.ja.md#引数のto_sがstring以外を返すとnginxrputsnginxechonginxredirectnginxfilterbodyがtypeerrorを出す776)：これらのメソッドと`Nginx::Filter#output`に、Stringでない引数を渡す呼び出しを探してください。その引数は、String、`nil`、`to_s`がStringを返す値のどれかに替えてください。
- [`mruby_set`のハンドラでは`Nginx::Async::HTTP.sub_request`が`RuntimeError`を出す](../../releases/v3.0.0.ja.md#mruby_setのハンドラではnginxasynchttpsub_requestがruntimeerrorを出す735)：`mruby_set`と`mruby_set_code`で、`Nginx::Async::HTTP.sub_request`を探してください。サブリクエストを待てるrewriteかaccessのハンドラで呼び、`Nginx::Var#set`で変数を設定してください。
- [`Nginx::Async::HTTP.last_response`が、レスポンスヘッダの前に終わったサブリクエストのステータスと空のボディを返す](../../releases/v3.0.0.ja.md#nginxasynchttplast_responseがレスポンスヘッダの前に終わったサブリクエストのステータスと空のボディを返す915)：`Nginx::Async::HTTP.last_response`、または`Nginx::Async::HTTP.sub_request`が返すレスポンスを読み、ステータスが0かを調べているコードや、失敗したサブリクエストの後に前のサブリクエストのステータス、ヘッダ、ボディを使っているコードを探してください。upstreamに接続できないか`proxy_read_timeout`までに応答が無いサブリクエストや、nginxが`return 404;`で応答するサブリクエストのように、レスポンスヘッダの前に終わったサブリクエストについて、v3.0.0は、nginxがそのサブリクエストを終えたときのステータス、空のボディ、サブリクエスト自身のヘッダを返します。nginxがそのサブリクエストを100以上のステータスで終えていないときは、500を返します。v2.7.18も同じです。
- [`Nginx::Async::HTTP.sub_request`が、ボディも`Content-Length`も無いGETを送る](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestがボディもcontent-lengthも無いgetを送る)：サブリクエストのlocationの先のサービスが、サブリクエストからクライアントのボディか`Content-Length`を読んでいなければ、対応は不要です。読んでいるときは、どちらも届かなくなるので、必要な値を`sub_request`のクエリで渡してください。v2.8.2も同じです。
- [`Nginx::Async::HTTP.sub_request`と`Nginx::Async::HTTP.last_response`が、upstreamへのサブリクエストのボディ全体を持つ](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestとnginxasynchttplast_responseがupstreamへのサブリクエストのボディ全体を持つ1040)：`proxy_pass`などのupstreamを使うlocationについて、`Nginx::Async::HTTP.sub_request`が返すレスポンスか`Nginx::Async::HTTP.last_response`のボディを読み、そのボディが切れたり空だったりするために、つなぎ合わせたり、やり直したり、長さを調べたりしているコードを探してください。v3.0.0は、そのlocationの出力のボディフィルタを通った後のボディ全体を返すので、そのようなコードは外せます。出力のボディフィルタがあるlocationから、upstreamが送ったバイト列を受け取りたいハンドラは、そのフィルタの無いlocationへサブリクエストを送ってください。メモリページ1つ分より大きいレスポンスには、サブリクエストのlocationで`subrequest_output_buffer_size`を大きくしてください。v2.8.2も同じです。
- [キーに`:method`、`:body`、`:headers`のどれかを持つクエリのHashは、`Nginx::Async::HTTP.sub_request`のオプションになる](../../releases/v3.0.0.ja.md#キーにmethodbodyheadersのどれかを持つクエリのhashはnginxasynchttpsub_requestのオプションになる1047)：`Nginx::Async::HTTP.sub_request`の2つ目の引数に、シンボルのキーの`:method`、`:body`、`:headers`のどれかを持つHashを渡す呼び出しを探してください。波括弧の無い書き方も含みます。キーを文字列で書くか、クエリを文字列で渡してください。どちらも、v2系で同じクエリになります。

  ```ruby
  Nginx::Async::HTTP.sub_request "/x", { "method" => "a" }   # /x?method=a on v2 and v3.0.0
  ```
- [サブリクエストの後の2回目の`Nginx::Async`の処理と、sleepに続くサブリクエストの後のレスポンスの書き込みが、v2.7.18の`RuntimeError`を出さずに動く](../../releases/v3.0.0.ja.md#サブリクエストの後の2回目のnginxasyncの処理とsleepに続くサブリクエストの後のレスポンスの書き込みがv2718のruntimeerrorを出さずに動く722-915)：`sub_request`の後の2回目の`Nginx::Async::HTTP.sub_request`か`Nginx::Async.sleep`と、rewriteハンドラかaccessハンドラで`Nginx::Async.sleep`に続く`sub_request`の後の`Nginx.rputs`か`Nginx.echo`を囲む、`RuntimeError`の`rescue`を探してください。v2.7.18とv2.7.19はそこで例外を出しますが、v3.0.0は2回目の処理を動かし、レスポンスを書きます。そのため`rescue`には入らず、リクエストは500でなくハンドラの応答を受け取ります。その`rescue`は削除してください。両方の系列で動かすスクリプトでは残してもかまいません。例外を避けるためだけにサブリクエストの後で処理を次へ渡していたハンドラは、自分でレスポンスを書けます。
- [`mruby_set`の値をStringに変換できないと500で応答する](../../releases/v3.0.0.ja.md#mruby_setの値をstringに変換できないと500で応答する735)：コードがString以外の値を返しうる`mruby_set`と`mruby_set_code`を探し、Stringを返すようにしてください。
- [logハンドラでは、ローカルのURIへの`Nginx.redirect`が`RuntimeError`を出す](../../releases/v3.0.0.ja.md#logハンドラではローカルのuriへのnginxredirectがruntimeerrorを出す770)：`mruby_log_handler`と`mruby_log_handler_code`のコードで、パスを渡す`Nginx.redirect`を探し、その呼び出しをrewrite、access、contentのどれかのハンドラへ移してください。
- [ハンドラが設定したステータスで出力を送り、`error_page`は効かない](../../releases/v3.0.0.ja.md#ハンドラが設定したステータスで出力を送りerror_pageは効かない779-783)：ハンドラのコードで、`Nginx.rputs`か`Nginx.echo`の前と後に呼ぶ`Nginx.return`、`Nginx.send_header`、`Nginx.status_code=`を探してください。そのハンドラのロケーションにある`error_page`も探してください。v3.0.0では出力をそのステータスで送り、そのステータスの`error_page`は効きません。

  ```ruby
  # v2: nginx's 401 page, or the page of an error_page for 401   v3.0.0: 401 with the JSON
  Nginx.rputs '{"error":"no key"}'
  Nginx.return Nginx::HTTP_UNAUTHORIZED
  ```

  `Nginx.rputs`が無ければ、どちらのバージョンもnginxの401のページか、`error_page`のページを返します。nginxのページや`error_page`に頼っていたハンドラは、出力を書かずにステータスを設定してください。出力の後に301、302、303、307、308を設定したとき、`Location`は、スクリプトが`Nginx::Headers_out`で設定した場合だけ付きます。出力の後の200未満のステータスでは500を返します。最初の出力の前に設定したステータスにも、v3.0.0では同じ規則を当てます。v2系は出力を200で送りました。200で送るつもりのハンドラは、出力の後に`Nginx.return Nginx::HTTP_OK`を呼び、ステータスを200に戻してください。`Nginx::HTTP_CLOSE`(444)では、出力の前でも後でも何も送らずに接続を閉じます。出力の後の444はv2系と同じです。v2系は、444の後に書いた出力を200で送りました。
- [ハンドラで効果の無いメソッドは、そのハンドラで`RuntimeError`を出す](../../releases/v3.0.0.ja.md#ハンドラで効果の無いメソッドはそのハンドラでruntimeerrorを出す826)：`mruby_log_handler*`、`mruby_output_header_filter*`、`mruby_output_body_filter*`、`mruby_set`、`mruby_set_code`のコードで、下の一覧の「新しく例外を出す場所」にあたるメソッドを探してください。v2系ではレスポンスに影響せずに戻ったこれらの呼び出しが、v3.0.0では、メソッドとハンドラを名前で示す`RuntimeError`を出します。呼び出しを消すか、「動く場所」のハンドラへ移してください。フェーズのハンドラは、post_read、server rewrite、rewrite、access、contentのハンドラを指します。

  - リクエストを読む`Nginx::Request`のgetter、`Nginx::Headers_in#[]`、`Nginx::Var`の読み出し、`Nginx::Connection`、`Nginx::Server`のgetter：動く場所は、リクエストのすべてのハンドラとフィルタです。新しく例外を出す場所はありません。
  - リクエストを変える`uri=`、`args=`、`method=`、`request_line=`、`Nginx::Headers_in#[]=`と`#delete`：動く場所は、`mruby_set`のハンドラとフェーズのハンドラです。新しく例外を出す場所は、logハンドラ、ヘッダフィルタ、ボディフィルタです。
  - 変数に代入する`Nginx::Var#NAME=`と`#set`：動く場所は、リクエストのすべてのハンドラとフィルタです。新しく例外を出す場所はありません。
  - レスポンスのヘッダを変える`Nginx::Headers_out#[]=`と`#delete`、`Nginx.status_code=`、ステータスを渡した`Nginx.return`と`Nginx.send_header`、`content_type=`：動く場所は、logハンドラを除くリクエストのすべてのハンドラとフィルタで、nginxがレスポンスのヘッダを送るまでです。新しく例外を出す場所は、logハンドラと、nginxがレスポンスのヘッダを送った後に動くほかのハンドラです。
  - 出力を書く`Nginx.rputs`と`Nginx.echo`：動く場所は、フェーズのハンドラとボディフィルタです。新しく例外を出す場所は、`mruby_set`のハンドラ、logハンドラ、ヘッダフィルタです。
  - ボディフィルタのボディを扱う`Nginx::Filter#body`、`#body=`、`#output`：動く場所は、ボディフィルタです。新しく例外を出すのは、ほかのハンドラの`#body`です。`#body=`と`#output`は、前から例外を出していました。

  `access_log`へ値を渡すlogハンドラは、logハンドラでも動く`Nginx::Var`で変数に代入してください。

  ```ruby
  # in mruby_log_handler_code
  Nginx::Request.new.headers_out["X-Cost"] = cost   # v2: no effect   v3.0.0: RuntimeError
  Nginx::Var.new.cost = cost.to_s                   # both: access_log writes $cost
  ```
- [`mruby_set`のハンドラと出力フィルタでは、ローカルのURIへの`Nginx.redirect`が`RuntimeError`を出す](../../releases/v3.0.0.ja.md#mruby_setのハンドラと出力フィルタではローカルのuriへのnginxredirectがruntimeerrorを出す833)：`mruby_set`、`mruby_set_code`、`mruby_output_header_filter*`、`mruby_output_body_filter*`のコードで、パスを渡した`Nginx.redirect`を探してください。v2系では呼び出しの中でリダイレクト先のロケーションのハンドラが動きましたが、v3.0.0では呼び出しが`RuntimeError`を出し、内部リダイレクトをしません。呼び出しは、rewriteかaccessのハンドラへ移してください。そこでは、ハンドラが終わったときにリダイレクトが効きます。

  ```ruby
  # in mruby_set_code: v2: the redirect runs inside the call   v3.0.0: RuntimeError, the variable is empty
  Nginx.redirect "/backend"
  # in mruby_rewrite_handler_code: the redirect takes effect when the handler ends, on v3.0.0
  Nginx.redirect "/backend"
  ```

- [nginxが知らない変数と、スクリプトからの変更を許さない変数への代入が例外を出す](../../releases/v3.0.0.ja.md#nginxが知らない変数とスクリプトからの変更を許さない変数への代入が例外を出す854)：`Nginx::Var`による代入(`v.<name> =`と`set`)を探してください。v2系のサーバーの`error.log`にある、`ngx_mrb_var_set_vector`と`ngx_mrb_var_set_func`の`is not found`、`not changeable`、`is not assinged`という`error`の行も探してください。これらの行には、代入が届かなかった変数の名前が書いてあります。v2系では、このような代入は行をログに書いて`nil`を返し、処理を続けました。v3.0.0では、nginxが知らない名前への代入は`NameError`を出し、スクリプトからの変更をnginxが許さない変数と、nginxが値を持たない変数への代入は`RuntimeError`を出します。変数を`set`か`mruby_variable`で宣言するか、`Nginx::Request`と`Nginx::Headers_in`のセッターでリクエストを変えてください。

  ```ruby
  v = Nginx::Var.new
  v.backend_url = "http://10.0.0.2/"   # no set or mruby_variable declares $backend_url: v2: nil and an error line   v3.0.0: NameError
  v.uri = "/other"                      # v2: nil and an error line   v3.0.0: RuntimeError
  Nginx::Request.new.uri = "/other"     # changes the URI on both
  ```

- [`Nginx::Headers_in#delete`と`Nginx::Headers_out#delete`が、その名前のヘッダをすべて取り除く](../../releases/v3.0.0.ja.md#nginxheaders_indeleteとnginxheaders_outdeleteがその名前のヘッダをすべて取り除く855)、[`Nginx::Headers_out`で設定した`Content-Type`、`Location`、`Date`、`Server`を、nginxが自分のヘッダとして扱う](../../releases/v3.0.0.ja.md#nginxheaders_outで設定したcontent-typelocationdateserverをnginxが自分のヘッダとして扱う855)、[ヘッダの名前にシンボルを使え、文字列でない値を`to_s`で変換する](../../releases/v3.0.0.ja.md#ヘッダの名前にシンボルを使え文字列でない値をto_sで変換する855)、[`Nginx::Headers_in#[]=`で足したリクエストヘッダを、`proxy_pass`が見分ける](../../releases/v3.0.0.ja.md#nginxheaders_inで足したリクエストヘッダをproxy_passが見分ける855)：`headers_in`と`headers_out`の`delete`、大文字と小文字を問わず`Content-Type`、`Location`、`Date`、`Server`を扱う呼び出し、同じlocationに`proxy_pass`か`grpc_pass`がある`[]=`を探してください。v3.0.0では、`delete`はv2系のように最初の1つではなく、その名前のヘッダをすべて取り除きます。レスポンスの4つのヘッダはnginx自身のヘッダになるので、レスポンスはそれぞれを1行だけ持ち、`[]`はnginxが持つ`Content-Type`を読みます。`charset=`の引数を持つ`Content-Type`は、引数の前の種類で`gzip_types`などに一致します。`/`で始まる`Location`は、`absolute_redirect`がonのときに絶対URLになり、`Server`や`Date`を削除するとnginx自身の値に戻ります。`proxy_pass`は、`proxy_set_header`かproxyモジュールが設定するヘッダについて、スクリプトが足した行ではなく自分の値を送ります。文字列でない値は、v2系では`TypeError`を出しましたが、v3.0.0では`to_s`で変換します。

  ```ruby
  h = Nginx::Request.new.headers_out
  h["Location"] = "/next"   # v2: Location: /next   v3.0.0: Location: http://<host>:<port>/next (absolute_redirect off keeps /next)
  h["Server"] = "edge"
  h.delete "Server"         # v2: no Server line    v3.0.0: nginx's own Server line
  h["X-Count"] = 3          # v2: TypeError         v3.0.0: X-Count: 3
  ```

  ```nginx
  # v3.0.0: the value of a request header that proxy_pass sets itself comes from proxy_set_header
  mruby_set_code $backend_host 'Nginx::Request.new.uri.start_with?("/api/") ? "api.internal" : "www.internal"';
  proxy_set_header Host $backend_host;
  ```

- [Rubyから設定するヘッダとリクエストの値にCR・LF・NULが含まれると、`ArgumentError`になる](../../releases/v3.0.0.ja.md#rubyから設定するヘッダとリクエストの値にcrlfnulが含まれるとargumenterrorになる)：クライアントの値から、ヘッダ、リダイレクト先のURL、リクエストのクエリ、メソッド、`unparsed_uri`を組み立てるハンドラと、`mruby_set $args`を探してください。その値にCR・LF・NULが含まれうるときは、先に取り除くか、`ArgumentError`を`rescue`して、自分で決めたステータスを返してください。`mruby_set $args`のコードでは`rescue`できないので、返す値から取り除いてください。v2.8.2も同じです。ただし、`mruby_set $args`がこのような値を返したとき、v2.8.2ではリクエストがクエリの無い状態で進み（コードが`Nginx::Async.sleep`で待ったときは500）、v3.0.0では必ず500になります。

  ```ruby
  r = Nginx::Request.new
  tenant = tenant_of(r)   # your own code; the value comes from the client
  begin
    r.headers_in["X-Tenant"] = tenant   # v2.8.1: accepted   v2.8.2 and v3.0.0: ArgumentError for a CR, an LF or a NUL
  rescue ArgumentError
    Nginx.return Nginx::HTTP_BAD_REQUEST
  end
  ```

- [`Nginx::Headers_out`で設定した`Content-Length`が、nginx自身の長さになる](../../releases/v3.0.0.ja.md#nginxheaders_outで設定したcontent-lengthがnginx自身の長さになる874)：大文字と小文字を問わず、`Content-Length`を扱う`headers_out`の呼び出しを探してください。v2.7.13までは、スクリプトの値がnginxの行とは別の2行目になりました。[v2.7.14](../../releases/v2.7.14.ja.md#nginxheaders_outで設定したcontent-lengthを応答のヘッダ行として送らなくなりました)は、スクリプトの値を送りません。v3.0.0では、`[]=`はnginxがボディを区切る長さを設定するので、レスポンスの`Content-Length`は1行だけになります。v3.0.0は、ヘッダを送る前に、nginxが送るボディの長さと違う値をその長さに置き換え、`error.log`に`warn`の行を出します。長さが分からないレスポンスは、chunkedで送ります。`[]`は、スクリプトが設定した値を返し、設定が無ければ、nginxがそのレスポンスに持つ長さを返します。`delete`は長さを外すので、レスポンスはchunkedになります。`[]=`に非負の十進でない値を渡すと、`ArgumentError`になります。

  ```ruby
  # each line on its own, in a content handler that then writes "hello world" with Nginx.rputs
  h = Nginx::Request.new.headers_out
  h["Content-Length"] = "3"    # v2.7.13: Content-Length: 11 and Content-Length: 3   v2.7.14: Content-Length: 11   v3.0.0: Content-Length: 11, and a warn line
  h["Content-Length"] = "11"   # v2.7.13: two Content-Length: 11 lines              v2.7.14 and v3.0.0: Content-Length: 11
  h["Content-Length"] = "-1"   # v2.7.13: Content-Length: 11 and Content-Length: -1  v2.7.14: Content-Length: 11   v3.0.0: ArgumentError
  ```

  ```ruby
  # in mruby_output_header_filter_code of a location whose proxy_pass upstream sends a Content-Length
  Nginx::Request.new.headers_out.delete "Content-Length"   # v3.0.0: no Content-Length, Transfer-Encoding: chunked (HTTP/1.1)
  ```

`Dir.children`、`Dir#each_child`、`Dir.empty?`と、`Dir`に対する`Enumerable`のメソッドは、v2系のスクリプトには新しいものです。最初の2つは`.`と`..`を含みません。詳しくは[新機能](../../releases/v3.0.0.ja.md#新機能)にあります。

## ログの<wbr>監視

- [`Exception#inspect`の形式が変わり、`error.log`の`mrb_run failed`の行も変わる](../../releases/v3.0.0.ja.md#exceptioninspectの形式が変わりerrorlogのmrb_run-failedの行も変わる561)：ログのパーサとアラートのルールで、`mrb_run failed`の行に対するパターンと、行の最後にある括弧の中の例外のクラスを探してください。

  ```
  v2:     mrb_run failed: return 500 HTTP status code to client: error: boom (RuntimeError)
  v3.0.0: mrb_run failed: return 500 HTTP status code to client: error: #<RuntimeError: boom>
  ```

  `\(RuntimeError\)$`のようなパターンは、`#<RuntimeError: `に書き換えます。
- [`--with-debug`のビルドでは、例外を出したstreamのセッションとフックも、例外のbacktraceを書く](../../releases/v3.0.0.ja.md#--with-debugのビルドでは例外を出したstreamのセッションとフックも例外のbacktraceを書く796)：ほとんどのビルドでは、変えるものはありません。`--with-debug`でビルドしたnginxでは、次のコードで発生した例外の後にも、HTTPと同じようにbacktraceが続くようになります。対象は、`mruby_stream`、`mruby_stream_init`、`mruby_stream_init_worker`、`mruby_stream_exit_worker`とそれぞれの`_code`の形、`mruby_stream_server_context_code`です。backtraceは、フレームごとに1行ずつ`error`のレベルで書きます。行の例は`/path/to/handler.rb:10:in bar`です。セッションのコードでは、各行にセッションのクライアントとサーバーが付きます。`mrb_run failed`の行は、文言もレベルも変わりません。`build.sh`の既定のビルドのように`--with-debug`を付けないビルドは、backtraceを書きません。`error`のレベルの行で例外を数えるアラートやログの解析では、代わりに`mrb_run failed`の行を数えてください。
- [`inspect`が例外を出すかString以外を返す例外は、クラス名で`error.log`に書く](../../releases/v3.0.0.ja.md#inspectが例外を出すかstring以外を返す例外はクラス名でerrorlogに書く799)：変えるものはありません。例外のクラスの`inspect`を定義し直し、例外を出すか、String以外を返すようにしたスクリプトでは、そのような例外ごとに、`error.log`に行が書かれるようになります。v2系は、この行を書いていませんでした。この行のレベルと、例外の前の文言は、ほかの`mrb_run failed`の行と同じです。レベルは`error`で、`mruby_stream_server_context_code`では`emerg`です。この行は、例外の`inspect`の代わりに、例外のクラスを示します。

  ```
  error: #<MyError> (inspect raised ArgumentError)
  error: #<MyError> (inspect did not return a String)
  ```

  そのような例外のメッセージを`error.log`で見るには、`inspect`がStringを返すようにしてください。
- [`NoMethodError`のメッセージがレシーバのクラスを示す](../../releases/v3.0.0.ja.md#nomethoderrorのメッセージがレシーバのクラスを示す561)：メッセージの後に` for <class>`が続くので、`undefined method 'foo'`で終わるパターンはもう一致しなくなりました。
- [nginxが設定を読む間のメッセージのレベルが`notice`から`info`になる](../../releases/v3.0.0.ja.md#nginxが設定を読む間のメッセージのレベルがnoticeからinfoになる565)：ログのパーサ、アラートのルール、起動のスクリプトで、`mechanism enabled`、`compile info`、`target variable`、`ngx_mruby NOTICE`を探してください。nginxは、起動しても、もうこれらの行を書きません。`nginx -t`は、これらを`[info]`で起動時のログに書きます。起動時のログは`-e`で指定したファイルで、指定しなければnginxに組み込んだエラーログのパスです。デフォルトでは、プレフィックスの下の`logs/error.log`です。nginxが起動時のログの行を端末にも出すのは`warn`以上だけなので、`nginx -t`の出力にはこれらの行が出ません。

  ```
  v2, start:                  [notice] ... ngx_mruby/<version> (mruby/3.3.0) mechanism enabled in ...
  v3.0.0, start:              no such line
  v3.0.0, nginx -t:           [info] ... ngx_mruby/<version> (mruby/4.1.1) mechanism enabled in ...   (startup log only)
  v3.0.0, nginx -t -e stderr: [info] ... ngx_mruby/<version> (mruby/4.1.1) mechanism enabled in ...   (terminal)
  ```

  モジュールが読み込まれたことをこれらの行で確かめるには、`nginx -t -e stderr`を実行してその出力を読むか、`nginx -t`の後に起動時のログを読んでください。

  ```sh
  nginx -t -e stderr 2>&1 | grep 'mechanism enabled'
  ```

- [`Nginx.module_version`と`mechanism enabled`の行が3.0.0を示す](../../releases/v3.0.0.ja.md#nginxmodule_versionとmechanism-enabledの行が300を示す823)：スクリプトで`Nginx.module_version`を探し、ログのパーサとアラートのルールで、`ngx_mruby/`の後のバージョンに対するパターンを探してください。`2.7.1`のようなv2系のバージョンとの比較や、`ngx_mruby/2\.`のようなパターンは、もう一致しません。v3.0.0とそのプレリリースは`3.0.0`を示します。
- [構文エラーのメッセージがPrismのものになる](../../releases/v3.0.0.ja.md#構文エラーのメッセージがprismのものになる678)：`unexpected end of file`のような、`syntax error`の後の文面に対するパターンは、もう一致しません。`SyntaxError`と、ファイルの名前と行に一致させてください。

  ```
  v2:     file (eval) line 1: syntax error, unexpected end of file
  v3.0.0: file (eval) line 1: syntax error, unexpected end-of-input; expected an expression after the operator
  ```

- [出力なしで終わるcontentハンドラが、500でなく、空のボディの200で応答する](../../releases/v3.0.0.ja.md#出力なしで終わるcontentハンドラが500でなく空のボディの200で応答する574)：`response body is empty. return NGX_HTTP_INTERNAL_SERVER_ERROR`に対するパターンは、メインのリクエストのcontentハンドラが出力なしで終わり、ステータスを設定していないか、nginxが自分では答えない200から299のステータスを設定しているときには、もう一致しません。200未満のステータスと、ほかのハンドラとサブリクエストで出力なしの`Nginx::HTTP_OK`には、今も一致しています。
- [空のボディで終わる出力のボディフィルタが、接続を閉じずにレスポンスを送る](../../releases/v3.0.0.ja.md#空のボディで終わる出力のボディフィルタが接続を閉じずにレスポンスを送る574)：nginxがこれらのレスポンスを送るので、`zero size buf in writer`のアラートは、もう出ません。
- [`access_log`が、mrubyのlogハンドラが設定した変数と、送ったステータスを書く](../../releases/v3.0.0.ja.md#access_logがmrubyのlogハンドラが設定した変数と送ったステータスを書く770)：`mruby_log_handler`と`mruby_log_handler_code`のディレクティブを探し、そのコードが`Nginx::Var`で代入する変数を探してください。代入は`v.NAME = ...`と`v.set "NAME", ...`の形です。次に、それらの変数を書く`log_format`の行を探してください。これらの行には、logハンドラが動く前の値でなく、logハンドラが代入した値が入るようになります。logハンドラが動く前の値を残したい行では、ロケーションで`set`が作ったコピーを書いてください。`set`はlogのフェーズより前に動きます。

  ```nginx
  set $tokens "-";
  set $tokens_before_log $tokens;
  ```

  アクセスログの行のステータスは、logハンドラが例外を出した後も、送ったステータスです。ngx_mrubyは、その例外の`mrb_run failed`の行を、これまでどおり`error.log`に書きます。

## C拡張と<wbr>mrbgems

次のコマンドは、gemのCのソースや、mrubyを組み込むプログラムのCのソースで、下のエントリーが扱う箇所を探します。

```sh
grep -rnE 'Data_Wrap_Struct|mrb_data_object_alloc|MRB_SET_INSTANCE_TT|MRB_ARGS_|mruby/ext/io\.h|mrb_alloca|mrb_open|allocf|MRB_NO_PRESYM' src/
```

- [C拡張：`MRB_TT_DATA`と宣言していないクラスのオブジェクトでは、Cのデータをラップできない](../../releases/v3.0.0.ja.md#c拡張mrb_tt_dataと宣言していないクラスのオブジェクトではcのデータをラップできない561)：`Data_Wrap_Struct`や`mrb_data_object_alloc`がオブジェクトを作るクラスには、どれも`mrb_define_class`の後にこの宣言が要ります。

  ```c
  struct RClass *c = mrb_define_class(mrb, "Uname", mrb->object_class);
  MRB_SET_INSTANCE_TT(c, MRB_TT_DATA);
  ```

- [C拡張：mrubyが、Cのメソッドに渡す引数の数を引数仕様で検査する](../../releases/v3.0.0.ja.md#c拡張mrubyがcのメソッドに渡す引数の数を引数仕様で検査する561)：各`mrb_define_method`の引数の仕様と、その`mrb_get_args`が読むものを、両方向で比べてください。`MRB_ARGS_REQ(2)`で定義し、`mrb_get_args(mrb, "S", &s)`で文字列を1つ読み、引数1つで呼ばれるメソッドは、`ArgumentError`を起こします。このメソッドは、`MRB_ARGS_REQ(1)`で定義してください。`MRB_ARGS_REQ(1)`で定義し、`"o|o"`を読み、引数2つで呼ばれるメソッドも例外を起こします。このメソッドは`MRB_ARGS_ARG(1, 1)`で定義してください。
- [C拡張：ヘッダと関数の名前が変わり、失敗したときの`mrb_open()`の戻り値が変わる](../../releases/v3.0.0.ja.md#c拡張ヘッダと関数の名前が変わり失敗したときのmrb_openの戻り値が変わる561)：例を示します。

  ```c
  #include <mruby/io.h>                    /* was <mruby/ext/io.h> */
  void *buf = mrb_temp_alloc(mrb, size);   /* was mrb_alloca(mrb, size) */
  mrb_state *mrb = mrb_open();             /* also in place of mrb_open_allocf(my_allocf, ud) */
  if (MRB_OPEN_FAILURE(mrb)) { /* ... */ } /* was: if (mrb == NULL) */

  /* a custom allocator, in place of mrb_default_allocf() or my_allocf */
  void *mrb_basic_alloc_func(void *ptr, size_t size) { /* ... */ }
  ```

- [C拡張：`mruby.h`をインクルードするソースに、生成されたヘッダが必要になる](../../releases/v3.0.0.ja.md#c拡張mrubyhをインクルードするソースに生成されたヘッダが必要になる561)：そのようなソースをmrubyのビルドの外でコンパイルするところでは、`-I<mruby>/include`の隣に`-I<mruby>/build/host/include`を加えてください。

## 結果を<wbr>確かめる

1. すべてのスクリプトを、mruby 4.1.1の`mrbc`でコンパイルします。このリリースを`sh build.sh`か`sh test.sh`でビルドした後なら、`mruby/bin/mrbc -c`でスクリプトの構文を確かめられます。`mrbc -c`は`Syntax OK`を出力するか、エラーの行を出力して終了ステータス1で終わります。メソッドの本体で定数に代入したときのエラーの行は、`<file>:2:3: syntax error, dynamic constant assignment`です。

   ```sh
   for f in /path/to/scripts/*.rb; do mruby/bin/mrbc -c "$f" || echo "check: $f"; done
   ```

2. スクリプトのうち`Nginx`のクラスを呼ばない部分を、両方のバージョンのmrubyで実行します。mruby 4.0.0のエントリーは、2026年10月4日から10月14日の間に、この方法で測りました。同じRubyのスクリプトを2つの`mruby`のバイナリで実行しました。1つはngx_mruby v2系に同梱のmruby 3.3.0から、もう1つは、mruby 4.0.0からビルドしたものです。どちらもUbuntu 22.04とgcc 11を使うDockerのコンテナの中でビルドし、mrubyの`default`のgemboxか、各バージョンのngx_mrubyのビルドのコアのgemを使いました。コアのgemは、3.3.0では`full-core`とiij/mruby-dir、4.0.0では`NGX_MRUBY_CORE_GEMS`です。mruby 4.1のエントリーは、2026年10月29日と10月31日に測りました。使ったのは、ngx_mrubyのhostのビルドが4.0.0と4.1.0-rc2で作った`mruby`コマンドと、mruby 3.3.0を`default`のgemboxでビルドした`mruby`コマンドです。4.1.0と4.1.0-rc2の違いは、バージョンの文字列、リリースの日付、文書だけです。「ngx_mrubyのテストスイートでもこの変化が出ました」と書いたエントリーは、ngx_mruby自身のレスポンスかログの行も変わったものです。同じことをするには、各バージョンの`mruby/`ディレクトリを別々のディレクトリにコピーし、それぞれで`rake MRUBY_CONFIG=default`を実行して、両方の`bin/mruby`でスクリプトを実行します。rakeは`mruby/build`にビルドし、そこにはモジュールのビルドが使うmrubyがあります。そのため、このrakeをngx_mrubyのチェックアウトの`mruby/`で実行しないでください。
3. テスト用のサーバに、このリリースのモジュールと設定を入れて動かし、各ハンドラに届くリクエストを送ります。そして、`error.log`で、`NoMethodError`、`TypeError`、`ArgumentError`、`SyntaxError`を含む`mrb_run failed`の行を探します。

次のものは同じ方法で確かめて変わっていなかったので、確かめる必要はありません。`String#size`と`#length`はバイトを数えます。mruby-encodingのgemはデフォルトのビルドに入っていません。詳しくは[コアのgem](../install/README.md#コアのgem)にあります。ほかに、引数の数が違うときの`ArgumentError`、`Exception#message`、`Struct#inspect`、`Float#to_s`、Integerの除算と剰余、mruby-sleepの`Kernel#sleep`と`#usleep`も変わっていません。
