# v3.0.0への移行

このガイドは、スクリプト、設定、ビルドを、ngx_mruby v2系からngx_mruby v3.0.0へ移すためのものです。このガイドが扱う変更は、どれもv3.0.0のリリースノートの[更新前に確認する挙動の変更](../../releases/v3.0.0.ja.md#更新前に確認する挙動の変更)に1回ずつ書いてあります。v2系が何をしたか、v3.0.0が何をするか、何に影響するか、何をすればよいかです。このガイドは、そのエントリーのそれぞれにリンクし、手順と例を加えます。エントリーが影響するスクリプトとビルドの見つけ方、スクリプトの変更の形、結果の確かめ方です。先に、動かしているバージョンより新しいv2系のリリースのリリースノートを読んでください。リリースノートは[docs/releases](../../releases/README.md)にあります。

v2.7.22までのngx_mruby v2系は、mruby 3.3.0を同梱しています。v2.8系とv3系は、mruby 4.1.1を同梱しています。4.1.1は、mruby 4.1のセキュリティの修正のリリースです。v2.8系には、`mrbgems/mruby3-compat`のgemもあります。このgemは、スクリプトとC拡張に、mruby 3.3の挙動の多くを戻します。戻すものの一覧は[What it restores](https://github.com/matsumotory/ngx_mruby/blob/v2.8.3/mrbgems/mruby3-compat/README.md#what-it-restores)にあります。v3系には、このgemがありません。そのため、v2.7系から移るときも、v2.8系から移るときも、mrubyの変更の影響は、v3.0.0に移るときに出ます。例の中の`v2`は、その両方です。v2.8.3がすでにv3.0.0と同じ挙動のとき、項目にそう書きます。同梱のmrubyのエントリーは、ngx_mrubyについて見つけて測った変更で、すべての変更の一覧ではありません。mruby自身が利用者に見える変更をまとめた一覧は、`mruby/`の`doc/mruby3.4.md`、`doc/mruby4.0.md`と、4.1の`NEWS.md`です。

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

  自前の`build_config.rb`では、iij/mruby-digestとmonochromegane/mruby-secure-randomを、この2つのgemに置き換えてください。下の表にあります。
- このリリースの`build_config.rb`を使うなら、モジュールをビルドし直してください。同梱のmrubyも一緒にビルドします。詳しくは[同梱のmrubyが3.3.0から4.1.1になる](../../releases/v3.0.0.ja.md#同梱のmrubyが330から411になる561-678-917-988)にあります。
- 自前の`build_config.rb`を使うなら、このリリースの`build_config.rb`に、自分のgemの行を加えるのが確実です。今のファイルを使い続けるなら、変える行を探してください。詳しくは[自前の`build_config.rb`は、mruby 4.1のコアgemの変更に合わせる必要がある](../../releases/v3.0.0.ja.md#自前のbuild_configrbはmruby-41のコアgemの変更に合わせる必要がある561-678)にあります。

  ```sh
  grep -nE 'gembox|mruby-print|hal-posix|mruby-task|mruby-encoding|mruby-sleep|mruby-env|mruby-process|regexp|ngx_mruby_core_gems|compat|auto-ssl|digest|secure-random|json|SYMBOL_MAX' build_config.rb
  ```

  | v2系の行 | v3.0.0の行 |
  |---|---|
  | `conf.gembox '../../mrbgems/ngx-mruby-core'`か`conf.gembox 'full-core'` | `ngx_mruby_core_gems(conf)`。下の説明のとおり |
  | `conf.gem './mrbgems/mruby3-compat'` | 無し |
  | `conf.gem './mrbgems/v2-compat'` | 無し |
  | `conf.gem './mrbgems/auto-ssl'` | 無し |
  | `conf.gem github: 'iij/mruby-digest'` | `conf.gem './mrbgems/digest'` |
  | `conf.gem github: 'monochromegane/mruby-secure-random'` | `conf.gem './mrbgems/secure-random'` |
  | `conf.gem github: 'mattn/mruby-json'` | `conf.gem './mrbgems/mruby-json'` |
  | `conf.gem github: 'mattn/mruby-onig-regexp'` | `conf.gem './mrbgems/mruby-onig-regexp'`と`conf.gem './mrbgems/onig-regexp-compat'` |
  | 無し | `conf.gem './mrbgems/core-ext'`と`conf.defines << 'MRB_SYMBOL_MAX=65536'` |

  最後の行の2つが無くてもビルドは通ります。ただし、スクリプトの結果がデフォルトのビルドと違います。例えば、`Array.new`のブロックの中の待ちは`FiberError`になります。`core-ext`は、コアのgemのすぐ後に書いてください。後に書いたgemが子クラスに定義する`[]`も対象になります。パスは、`build_config.rb`からの相対パスです。

  ngx_mrubyのデフォルトのビルドが入れるコアのgemを残すには、このリリースの`build_config.rb`から`NGX_MRUBY_CORE_GEMS`と`ngx_mruby_core_gems`をコピーし、そのファイルと同じように、gemboxの代わりに`ngx_mruby_core_gems(conf)`を呼んでください。gemを減らすビルドでは、`NGX_MRUBY_CORE_GEMS - %w[...]`を渡します。一覧に無いgemを加えるには、[コアのgem](../install/README.md#コアのgem)に従ってください。

  `mrbgems/onig-regexp-compat`は、マッチの後に`$1`や`$&`などの値を読めるようにするgemです。詳しくは[`$1`や`$&`などの特殊変数の値を、`$~`から読む](../../releases/v3.0.0.ja.md#1やなどの特殊変数の値をから読む678-1001)にあります。
- 新しくチェックアウトしたツリーやソースのアーカイブからのビルドは、サードパーティのmrbgemsを、`build_config.rb.lock`が記録するコミットで取ってきます。詳しくは[サードパーティのmrbgemを`build_config.rb.lock`が記録するコミットでビルドする](../../releases/v3.0.0.ja.md#サードパーティのmrbgemをbuild_configrblockが記録するコミットでビルドする558)にあります。`mruby/build`を残しているツリーでは、ロックを変えたら、次のビルドの前に`mruby/build`を消してください。消さないと、クローンに新しいコミットが無いときに、rakeが`fatal: reference is not a tree`で止まります。

  ```sh
  rm -rf mruby/build
  ```

  gemを別のコミットでビルドするには、[gemのコミットとbuild_config.rb.lock](../install/README.md#gemのコミットとbuild_configrblock)に従ってください。
- `build.sh`と`test.sh`は、nginxとOpenSSLのソースをhttpsでダウンロードし、`fetch_source.sh`にあるSHA-256と比べます。詳しくは[`build.sh`と`test.sh`が、ダウンロードしたnginxとOpenSSLのソースを確かめる](../../releases/v3.0.0.ja.md#buildshとtestshがダウンロードしたnginxとopensslのソースを確かめる1072)にあります。`build.sh`をリポジトリの外にコピーして使うときは、`fetch_source.sh`も一緒にコピーしてください。v2.8.3も同じです。
- リポジトリの一番上のDockerfileは、置かれたチェックアウトをビルドし、sudoとopenssh-serverをインストールしません。詳しくは[リポジトリの一番上のDockerfileが、置かれたチェックアウトをビルドする](../../releases/v3.0.0.ja.md#リポジトリの一番上のdockerfileが置かれたチェックアウトをビルドする1072)にあります。使いたいバージョンのチェックアウトでイメージをビルドしてください。v2.8.3も同じです。
- デフォルトのビルドには、auto-sslのmrbgemと、それと一緒に入っていたクラスがありません。詳しくは[既定のビルドからauto-sslのmrbgemと、それに伴うクラスが無くなる](../../releases/v3.0.0.ja.md#既定のビルドからauto-sslのmrbgemとそれに伴うクラスが無くなる556)にあります。それらを使うスクリプトを探す手順は、[スクリプト](#スクリプト)の節に書いてあります。
- このリリースのどのビルドにもauto-sslのmrbgemはなく、mrubyのビルドは`NGX_MRUBY_AUTO_SSL`をもう読みません。詳しくは[auto-sslのmrbgemと`NGX_MRUBY_AUTO_SSL`が無くなる](../../releases/v3.0.0.ja.md#auto-sslのmrbgemとngx_mruby_auto_sslが無くなる640)にあります。この変数は効かないので、ビルドの環境から外してください。`Nginx::SSL::ACME`で証明書を取得しているサーバーは、アップグレードの前にnginxの[ngx_http_acme_module](https://nginx.org/en/docs/http/ngx_http_acme_module.html)、つまりnginx-acmeに移るか、v2系を使い続けてください。ファイルやRedisのようなストアにすでにある証明書を送るだけのサーバーは、`Nginx::SSL`で証明書を設定してください。書き方は[サーバー名で証明書を選ぶ](../guides/certificate-lookup.md)にあります。次のコマンドで、それを使うビルドと設定を探します。

  ```sh
  grep -rnE 'NGX_MRUBY_AUTO_SSL|auto-ssl|Nginx::SSL::ACME' /path/to/build/scripts /path/to/nginx/conf
  ```
- 自前の`build_config.rb`でmruby-jsonの行を変えるときは、自分の`build_config.rb.lock`からもmruby-jsonのエントリーを消し、次のビルドの前に`mruby/build`を消してください。詳しくは[デフォルトのビルドは、mruby-jsonを`mrbgems/`から取る](../../releases/v3.0.0.ja.md#デフォルトのビルドはmruby-jsonをmrbgemsから取る)にあります。
- OnigmoかOnigurumaの開発用のファイルがある機械でも、ビルドは、正規表現に`mrbgems/mruby-onig-regexp`のonigmoを使います。詳しくは[ビルドが、いつも`mrbgems/mruby-onig-regexp`のonigmoを使う](../../releases/v3.0.0.ja.md#ビルドがいつもmrbgemsmruby-onig-regexpのonigmoを使う)にあります。このonigmoには、正規表現のセキュリティの修正が入っています。詳しくは[mruby-onig-regexpが同梱するonigmoを、正規表現のセキュリティ修正のために更新する(CVE-2026-110264、CVE-2026-89078)](../../releases/v3.0.0.ja.md#mruby-onig-regexpが同梱するonigmoを正規表現のセキュリティ修正のために更新するcve-2026-110264cve-2026-890781014)にあります。v2系の行は、gemをGitHubから取ります。v2.8.3は、この行でも`mrbgems/`のコピーをビルドします。この行を残すのは、機械のライブラリを使う必要があるビルドだけです。

  ```ruby
  # only for the library of the machine; the limit of the steps of a search is in ./mrbgems/mruby-onig-regexp
  conf.gem github: 'mattn/mruby-onig-regexp'
  conf.gem './mrbgems/onig-regexp-compat'
  ```
- `--with-openssl-src`か`OPENSSL_SRC_VERSION`を使うビルドでは、nginxと動的モジュールが、このOpenSSLのソースツリーで共有ライブラリを探さなくなります。詳しくは[nginxが、`--with-openssl-src`のソースツリーを探さない](../../releases/v3.0.0.ja.md#nginxが--with-openssl-srcのソースツリーを探さない)にあります。静的ビルドは、ライブラリを中に持つので、変えるものはありません。動的モジュールがライブラリを見つけられないと、`nginx -t`が、`libcrypto.so.3: cannot open shared object file`と表示するか、システムのライブラリに無いバージョンの名前を表示します。ソースツリーの`.openssl/lib/`から、`libssl.so.3`と`libcrypto.so.3`を、rootだけが書き込めるディレクトリにコピーし、そのディレクトリを指定してビルドしてください。v2.8.3にも同じオプションがあります。v2.8.3の動的ビルドがソースツリーを使うのは、rootだけがツリーに書き込めるときだけです。

  ```sh
  BUILD_DYNAMIC_MODULE=TRUE sh ./build.sh --with-openssl-src=/usr/local/src/openssl-3.5.10 --with-openssl-rpath=/opt/openssl/lib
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

- [post-readハンドラとserver rewriteハンドラのためにボディを読む前に、`client_max_body_size`が効く](../../releases/v3.0.0.ja.md#post-readハンドラとserver-rewriteハンドラのためにボディを読む前にclient_max_body_sizeが効く)：`mruby_enable_read_request_body on`と、post-readかserver rewriteのハンドラがある`server`のブロックを探してください。nginxがlocationを選ぶ前に応答するものがあるときは、`server`のブロックの`client_max_body_size`を、受け取るボディの最大の大きさにしてください。`Content-Length`がそれより大きいリクエストには413を返し、ハンドラは動きません。応答するものには、ハンドラ自身、`server`のブロックの`return`かリダイレクトの`rewrite`、`error_page`の名前付きのlocationがあります。この413に使う`error_page 413`、`always`を付けた`add_header`、`access_log`、logハンドラも、`server`のブロックに書いてください。locationの中だけに書いたものは効きません。v2.8.3も同じです。

  ```sh
  grep -rnE 'mruby_(enable_read_request_body|post_read_handler|server_rewrite_handler)' /etc/nginx
  ```

  ```nginx
  server {
      # the largest body that the handler takes; without this line, the limit is 1m
      client_max_body_size 20m;
      mruby_enable_read_request_body on;
      mruby_server_rewrite_handler /etc/nginx/mruby/receive.rb cache;

      # v2: a larger body reaches the handler   v3.0.0: 413, before nginx reads it
      error_page 413 /too_large.html;
      root /srv/www;
  }
  ```

- [1つのコンテキストに2回書いたstreamのフックを、`nginx -t`が断る](../../releases/v3.0.0.ja.md#1つのコンテキストに2回書いたstreamのフックをnginx--tが断る834)：各`stream {}`のブロックとその中の各`server {}`で、`mruby_stream`と`mruby_stream_code`を合わせて2つ以上書いていないかを探してください。各`stream {}`のブロックでは、`mruby_stream_init`と`mruby_stream_init_code`、`mruby_stream_init_worker`と`mruby_stream_init_worker_code`、`mruby_stream_exit_worker`と`mruby_stream_exit_worker_code`のそれぞれについても、2つ以上書いていないかを探してください。v2系でコードが動いていたのは後のディレクティブなので、それを残し、ほかを消してください。v3.0.0のモジュールの`nginx -t`は、2つ目のディレクティブとその行を示します。

  ```
  nginx: [emerg] "mruby_stream_code" directive is duplicated in /etc/nginx/nginx.conf:42
  ```

  `stream {}`のブロックに1つ、`server {}`に1つ書いたディレクティブは、これまでどおり使えます。そのserverは、自分のコードを動かします。ファイルを読めないstreamのディレクティブの`mrb_string(...) load failed`の行に合わせたアラートは、`mrb_file(`にも合うようにしてください。そのような行は、v3.0.0では、HTTPのディレクティブと同じく`mrb_file(PATH) open failed`になります。

- [`mruby_stream_init`のコードの例外が、その設定だけを失敗させ、コードはnginxがポートを開く前に動く](../../releases/v3.0.0.ja.md#mruby_stream_initのコードの例外がその設定だけを失敗させコードはnginxがポートを開く前に動く)：`mruby_stream_init`と`mruby_stream_init_code`に、同じnginxのポートに接続するコードがないかを確かめ、あれば`mruby_stream_init_worker`に移してください。v2.8.4にも同じ変更があります。

- [`Nginx::Server#add_listener`が、渡されたIPv6のアドレスと`unix:`のパスで待ち受ける](../../releases/v3.0.0.ja.md#nginxserveradd_listenerが渡されたipv6のアドレスとunixのパスで待ち受ける)：`mruby_server_context_handler_code`で`add_listener`を探してください。IPv6のアドレスと`unix:`のパスが、`listen`ディレクティブと同じように使えます。nginxがパスから作っていた名前でUNIXドメインソケットに接続しているクライアントがあれば、設定に書いたパスに接続するように変えてください。v2.8.3も同じです。

- [`http`か`server`のレベル、またはlocationに書いた出力フィルタが、その下のlocationで動く](../../releases/v3.0.0.ja.md#httpかserverのレベルまたはlocationに書いた出力フィルタがその下のlocationで動く835)：フィルタのディレクティブを探し、

  ```sh
  grep -rnE 'mruby_output_(header|body)_filter' /etc/nginx
  ```

  それぞれを書いたブロックを確かめてください。`http {}`のブロックに書いたフィルタは、すべてのserverのすべてのlocationで動くようになります。`server {}`のブロックに書いたフィルタはそのserverのすべてのlocationで、`location`に書いたフィルタは入れ子のlocationとその`if`のブロックで動くようになります。ただし、同じ種類の自分のフィルタを書いたレベルでは、そのフィルタが動きます。静的なファイルやupstreamのレスポンスを含め、そこでのすべてのレスポンスでフィルタが動いてよいかを確かめ、一部のlocationだけで動かすフィルタは、それらのlocationに移してください。v2系では、こうしたフィルタはこれらのlocationでは動かず、`server {}`のブロックに書いたフィルタだけが、どのlocationにも一致しないリクエストで動いていました。下の1つのlocationだけでフィルタを動かさないときは、そのlocationをブロックの外に出すか、何もしないフィルタを書いてください。レスポンスはこのフィルタを通るので、`Range`つきのリクエストにはボディの全体を返します。

  ```nginx
  location /doc/ {
      alias /srv/doc/;
      mruby_output_body_filter /etc/nginx/mruby/filter.rb cache;

      location /doc/raw/ {
          alias /srv/doc/raw/;
          mruby_output_body_filter_code 'nil';   # v2: no filter runs here without this line   v3.0.0: the one of /doc/ does
      }
  }
  ```

- [mrubyのヘッダフィルタだけを持ち、ボディフィルタを持たないlocationが、ファイルをメモリに読み込まない](../../releases/v3.0.0.ja.md#mrubyのヘッダフィルタだけを持ちボディフィルタを持たないlocationがファイルをメモリに読み込まない847)：変えるものはありません。レスポンスは変わりません。`mruby_output_header_filter`か`mruby_output_header_filter_code`を持ち、mrubyのボディフィルタを持たないlocationでは、静的なファイルのようにファイルを返すレスポンスについて、nginxがそのファイルを`output_buffers`のバッファへ読み込まなくなります。ボディフィルタを持たないとは、location自身のボディフィルタも、引き継いだボディフィルタも無いことです。`sendfile on`のとき、nginxは、mrubyのフィルタの無いlocationと同じように、先に読み込まずにファイルを`sendfile`で送ります。`sendfile off`のとき、カーネルTLSを使わないHTTPSの接続のとき、gzip、SSI、subのようなフィルタがレスポンスを処理するときは、何も変わりません。
- [mrubyのヘッダフィルタだけを通るHEADのレスポンスの後と、`Content-Length`の無いレスポンスでmrubyのボディフィルタを通るHEADのレスポンスの後も、接続を使える](../../releases/v3.0.0.ja.md#mrubyのヘッダフィルタだけを通るheadのレスポンスの後とcontent-lengthの無いレスポンスでmrubyのボディフィルタを通るheadのレスポンスの後も接続を使える848)：変えるものはありません。mrubyのヘッダフィルタを持ち、mrubyのボディフィルタを持たないlocationへのHEADのリクエストと、mrubyのボディフィルタを持つlocationへの、`Content-Length`の無いレスポンスになるHEADのリクエストで、nginxはヘッダの後に接続を閉じなくなります。`Content-Length`の無いレスポンスには、`autoindex`の一覧や、`Content-Length`の無いupstreamのレスポンスがあります。nginxは、再利用できる接続を次のリクエストのために開いておきます。クライアントが受け取るヘッダは変わりません。v2.7.12も同じです。接続を意図して閉じる場合は、nginxのkeep-aliveの設定(`keepalive_timeout`、`keepalive_requests`)を使ってください。
- [mrubyの出力フィルタを通る204と304のレスポンスの後も、接続を使える](../../releases/v3.0.0.ja.md#mrubyの出力フィルタを通る204と304のレスポンスの後も接続を使える849)：変えるものはありません。mrubyのヘッダフィルタかボディフィルタを通る204と304のレスポンスで、nginxはヘッダの後に接続を閉じなくなります。こうしたレスポンスには、静的なファイルへの`If-Modified-Since`か`If-None-Match`の付いたGETにnginxが返す304と、`return 204;`の204があります。クライアントが受け取るステータスとヘッダは変わらず、ヘッダの後にボディは続きません。v2.7.12も同じです。接続を意図して閉じる場合は、nginxのkeep-aliveの設定(`keepalive_timeout`、`keepalive_requests`)を使ってください。
- [出力ボディフィルタのあるlocationは、`Range`つきのリクエストに、フィルタの作ったボディの全体を返す](../../releases/v3.0.0.ja.md#出力ボディフィルタのあるlocationはrangeつきのリクエストにフィルタの作ったボディの全体を返す)：`mruby_output_body_filter`か`mruby_output_body_filter_code`を自分で持つか、上のブロックから受け継ぐlocationのうち、クライアントが一部だけを求めるファイル、キャッシュされたレスポンス、upstreamのレスポンスを返すものを探してください。たとえば、ダウンロードの再開や動画です。そこでは、クライアントにボディの全体が200で届き、nginxはリクエストごとにレスポンスの全体をupstreamから取ります([出力ボディフィルタのあるlocationは、`Range`つきのリクエストでも、upstreamからレスポンスの全体を取る](../../releases/v3.0.0.ja.md#出力ボディフィルタのあるlocationはrangeつきのリクエストでもupstreamからレスポンスの全体を取る))。範囲で答えるには、このようなファイルを、ボディフィルタの無いlocationから返してください。設定が自分で送る`Range`は、今までどおりupstreamに届き、フィルタはその範囲だけを受け取ります。ボディの中の何かを隠すフィルタや確かめるフィルタのあるlocationでは、その行を消してください。v2.8.4も同じです。v2.8.3は、ファイルとキャッシュされたレスポンスで同じように動きます。

  ```nginx
  location /download/ {              # no body filter, here or in a block above: 206 with the range
      alias /srv/download/;
  }

  location /pages/ {
      # not here: proxy_set_header Range $http_range;
      proxy_pass http://backend;     # the upstream sends the whole body
      mruby_output_body_filter /etc/nginx/mruby/filter.rb cache;
  }
  ```
- [出力ヘッダフィルタのあるlocationは、末尾を越える範囲に416を返す](../../releases/v3.0.0.ja.md#出力ヘッダフィルタのあるlocationは末尾を越える範囲に416を返す)：`mruby_output_header_filter`か`mruby_output_header_filter_code`のコードが、動いた回数を数えるか、動くたびにヘッダを足すのでなければ、必要な変更はありません。このコードは、nginxのほかのエラーページと同じように、416のレスポンスでもう一度動きます。v2.8.3も同じです。
- [`slice`を使うlocationで、出力ボディフィルタがボディ全体に1回動く](../../releases/v3.0.0.ja.md#sliceを使うlocationで出力ボディフィルタがボディ全体に1回動く)：`mruby_output_body_filter*`が動くlocationで、`slice`を探してください。上のブロックに書いたフィルタが動くlocationも含みます。最初の部分より後ろから始まる範囲には、416を返します。新しいボディの全体を返すには、accessハンドラでヘッダを消してください。大きなファイルは、ボディフィルタの無いlocationから返してください。v2.8.3も同じです。

  ```nginx
  location /files/ {
      slice 1m;
      proxy_set_header Range $slice_range;
      proxy_pass http://backend;
      mruby_output_body_filter /etc/nginx/mruby/filter.rb cache;
      # a range after the first part: 416 on v3.0.0; with this line, 200 with the whole new body
      mruby_access_handler_code 'Nginx::Request.new.headers_in.delete("Range"); Nginx.return Nginx::DECLINED';
  }
  ```
- [`slice`で組み立てるレスポンスの範囲は、ヘッダフィルタが別のステータスを設定すると416になる](../../releases/v3.0.0.ja.md#sliceで組み立てるレスポンスの範囲はヘッダフィルタが別のステータスを設定すると416になる)：変えるものはありません。`slice`のあるlocationでリクエストを断るには、ヘッダフィルタのステータスではなく、accessハンドラで答えてください。v2.8.4も同じです。
- [出力ヘッダフィルタが101か`CONNECT`のレスポンスにステータスを設定すると、upstreamとの接続を終える](../../releases/v3.0.0.ja.md#出力ヘッダフィルタが101かconnectのレスポンスにステータスを設定するとupstreamとの接続を終える)：upstreamが101を返せるlocation(`proxy_set_header Upgrade`、WebSocket)と、`tunnel_pass`のあるlocationで動く、出力ヘッダフィルタを読んでください。`http`のブロックか`server`のブロックに書いたものも含みます。200以上のステータスと例外は、そこで接続を終えます。クライアントの確認は、upstreamにリクエストが届く前に動くaccessハンドラで行ってください。v2.8.3も同じです。

  ```nginx
  location /ws/ {
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection upgrade;
      proxy_pass http://backend;
      # v2: the two are connected all the same   v3.0.0: 403, and the connection closes
      mruby_output_header_filter_code 'Nginx.return Nginx::HTTP_FORBIDDEN unless Nginx::Var.new.cookie_session';
  }
  ```
- [出力ボディフィルタを通ったレスポンスを後ろのnginxのフィルタがチャンク形式にしても、接続を次のリクエストに使える](../../releases/v3.0.0.ja.md#出力ボディフィルタを通ったレスポンスを後ろのnginxのフィルタがチャンク形式にしても接続を次のリクエストに使える)：必要な変更はありません。v2.8.3も同じです。
- [`image_filter_buffer`より大きい画像は、ボディフィルタがあっても415になる](../../releases/v3.0.0.ja.md#image_filter_bufferより大きい画像はボディフィルタがあっても415になる)：`mruby_output_body_filter`か`mruby_output_body_filter_code`のあるlocationで、`image_filter`を探してください。コードは415のHTMLでも動くので、ボディを画像として読む前に、レスポンスの種類を確かめてください。v2.8.4も同じです。
- [失敗したリロードの後に起動したワーカーでも、nginxが使い続ける設定の出力フィルタが動く](../../releases/v3.0.0.ja.md#失敗したリロードの後に起動したワーカーでもnginxが使い続ける設定の出力フィルタが動く)：変えるものはありません。v2.8.3も同じです。v2.8.2までは、リロードが失敗したら、設定を直してもう一度リロードするか、nginxを再起動してください。
- [`mruby_upstream_keepalive`のあるupstreamブロックで、`least_time header inflight`がレスポンスのヘッダを受け取るまでの時間を集計する](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveのあるupstreamブロックでleast_time-header-inflightがレスポンスのヘッダを受け取るまでの時間を集計する)：`least_time header inflight`と`mruby_upstream_keepalive`の両方がある`upstream {}`のブロックを探してください。

  ```sh
  grep -rnE 'least_time|mruby_upstream_keepalive' /etc/nginx
  ```

  `--with-http_ssl_module`付きでビルドしたnginx 1.31では、このようなブロックは、レスポンスごとにヘッダを受け取るまでの時間を集計し、nginx自身の`keepalive`と同じように、ヘッダを早く返すサーバーを優先するようになります。v2.7.17より前のv2系では、1秒後に応答するサーバーにも、すぐに応答するサーバーと同じ数のリクエストを送っていました。ヘッダまでの時間で転送先を選ばせたくないブロックは、`least_conn`のような別の方法に替えてください。
- [`mruby_upstream_keepalive`は、リクエストボディを送り切っていないupstreamの接続を保持しない](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveはリクエストボディを送り切っていないupstreamの接続を保持しない)：変えるものはありません。nginxがリクエストボディを送り切る前にupstreamが応答したとき、その接続を後続のリクエストのために保持せず、nginx自身の`keepalive`と同じように閉じます。次のリクエストは、新しい接続を開きます。v2.7.17も同じです。
- [`mruby_upstream_keepalive`は、SSL無しでビルドしたモジュールでは、閉じられない接続を保持しない](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveはssl無しでビルドしたモジュールでは閉じられない接続を保持しない)：設定で変えるものはありません。`--with-compat`付き、`--with-http_ssl_module`無しでビルドしたモジュールを、SSL付きのnginxで使うとき、`mruby_upstream_keepalive`のあるブロックの`https`のupstreamへの接続を保持しなくなります。このビルドは`ngx_ssl_shutdown`を呼べないので、接続を保持せず、閉じる処理をnginxに任せます。nginxは、リクエストごとに接続を開いて閉じます。使い回すには、`--with-http_ssl_module`付きでモジュールをビルドしてください。v2.7.17も同じです。
- [`mruby_upstream_keepalive`が、接続をlocationごとに保つ](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveが接続をlocationごとに保つ)：複数のlocationが使う`upstream {}`ブロックで、`mruby_upstream_keepalive`を探してください。v2系では、すべてのlocationが、ブロックのすべての接続を使います。v3.0.0では、自分のlocationが開いた接続だけを使います。また、v3が対応するnginxは、ブロックに`keepalive 0;`が無いと、このディレクティブより先に、自分で接続を保ちます。

  ```nginx
  upstream backend {
      server 127.0.0.1:8081;
      keepalive 0;                         # nginx keeps none itself
      mruby_upstream_keepalive 16 shared;  # as on v2: for all locations of the block
  }
  ```

  `proxy_ssl_certificate`、`proxy_ssl_verify`、`proxy_ssl_name`、`proxy_http_version`がlocationごとに違うときは、`shared`を書かないでください。
- [`mruby_upstream_keepalive`は、終了する途中のワーカーではupstreamとの接続を残さない](../../releases/v3.0.0.ja.md#mruby_upstream_keepaliveは終了する途中のワーカーではupstreamとの接続を残さない)：変えるものはありません。v2.8.4も同じです。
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
grep -rnE 'valid_encoding\?|allbits\?|anybits\?|nobits\?|remove_const|const_missing|IPSocket|module_function|append_features|prepend_features|extend_object|singleton_method_added|\.(included|extended|prepended|inherited|method_added)\(|initialize_copy|respond_to_missing|respond_to\?|method_defined\?|method_missing|instance_methods|\.methods|iv_var|default_proc *=|FileTest|srand|Random\.new|Set\.new|Set\[|flatten_merge|\.hash([^a-z_]|$)|RuntimeError|\.server *=|upstream_server *=|SystemStackError|uri_args|post_args|remote_ip|remote_addr|request_body|\.all([^a-z?]|$)|rack\.input|HTTP::Parser' /path/to/scripts
```

次のコマンドは、upstreamへのリクエストやレスポンスへの効き方が、例外も`error.log`の行も無く変わる呼び出しを探します。

```sh
grep -rnE '\.(uri|args|unparsed_uri|content_type) *=[^=~]|[Hh]eaders_(in|out)|Nginx\.(return|redirect|send_header|status_code|rputs|echo)|(^|[^a-z_.])run[ (]' /path/to/scripts
```

`nginx.conf`のファイルにある`*_code`のディレクティブのインラインのコードも、同じように検索してください。次の項目では、名前だけでは足りないところで何を探すかを書き、変更の例を示します。

- [`Hash#inspect`と`Hash#to_s`の形式が変わる](../../releases/v3.0.0.ja.md#hashinspectとhashto_sの形式が変わる561)：値がHashかHashのArrayになるところで`inspect`、`to_s`、`"#{...}"`、`%s`を使う`sprintf`や`format`を探してください。スクリプトやテストが比べる文字列の`=>`も探してください。

  ```ruby
  h = {"q" => "x"}
  Nginx.rputs h.to_s               # v2: {"q"=>"x"}   v3.0.0: {"q" => "x"}
  Nginx.rputs JSON.generate(h)     # {"q":"x"} on both
  ```

- [`Float#to_s`が、15桁まででなく17桁までの数字を返す](../../releases/v3.0.0.ja.md#floatto_sが15桁まででなく17桁までの数字を返す)：Floatを計算して、ボディ、ヘッダ、JSON、ログの行、キーに書くところを探し、先に丸めてください。

  ```sh
  grep -rnE '\.to_f([^a-z_]|$)|Float\(|[0-9]\.[0-9]' /path/to/scripts
  ```

  ```ruby
  Nginx.rputs 0.1 + 0.2                        # v2: 0.3   v3.0.0: 0.30000000000000004
  Nginx.rputs JSON.generate("a" => 0.1 + 0.2)  # v2: {"a":0.3}   v3.0.0: {"a":0.30000000000000004}
  Nginx.rputs((0.1 + 0.2).round(2))            # 0.3 on both
  Nginx.rputs sprintf("%.2f", 0.1 + 0.2)       # 0.30 on both
  ```
- [`Set#inspect`と`Set#to_s`の形式が変わり、`Set#flatten_merge`が無くなる](../../releases/v3.0.0.ja.md#setinspectとsetto_sの形式が変わりsetflatten_mergeが無くなる561)：Setについても、同じように検索してください。要素が`sort`で比べられるものなら、`set.to_a.sort.join(",")`は、どちらのバージョンでも同じ文字列を返します。`sort`を付けないと、並び順が違うことがあります(次の項目)。上の検索は、`flatten_merge`も見つけます。`s.flatten_merge(t)`は、`s.merge(Set.new(t).flatten)`に書き換えます。`t`がSetかArrayなら、この式はどちらのバージョンでも、v2系の`s.flatten_merge(t)`と同じSetを返します。`s.merge(t.flatten)`がそのSetを返すのは、`t`がSetのときだけです。`t`がArrayだと、`Array#flatten`は中のArrayを平坦化してSetを残し、`flatten_merge`とは逆になります。

  ```ruby
  t = [2, Set.new([3])]
  Set.new([1]).flatten_merge(t)            # v2: the Set of 1, 2 and 3   v3.0.0: NoMethodError
  Set.new([1]).merge(Set.new(t).flatten)   # the Set of 1, 2 and 3 on both
  Set.new([1]).merge(t.flatten)            # the Set of 1, 2 and a Set that holds 3, on both
  ```

- [`Set`がmruby 4.1のものになり、要素を追加した順に返さない](../../releases/v3.0.0.ja.md#setがmruby-41のものになり要素を追加した順に返さない)：上の検索で見つかるスクリプトが、`first`、`to_a`、`each`、`join`で取り出した要素をどう使っているかを確かめてください。順が要るところでは、要素を並べ替えるか、配列かHashのキーを使います。v3.0.0では、`Set`から派生したクラスは、インスタンス変数を持てません。Setをインスタンス変数に持つクラスに書き換えてください。

  ```ruby
  s = Set.new(%w[web1 web2 web3 web4 web5])
  s.first          # v2: "web1"   v3.0.0: another element
  s.to_a.sort[0]   # "web1" on both
  ```

- [224個を超える文字列を持つSetの順が、起動とリロードで変わる](../../releases/v3.0.0.ja.md#224個を超える文字列を持つsetの順が起動とリロードで変わる)：数値、シンボル、配列、Struct、Hashの要素でも同じです。順が要るところでは、`set.to_a.sort.join(",")`のように、要素を並べ替えてください。追加した順が要るときは、配列かHashのキーを使ってください。

- [文字列を入れたキーが、その文字列の代わりになるオブジェクトを入れたキーでは見つからなくなる](../../releases/v3.0.0.ja.md#文字列を入れたキーがその文字列の代わりになるオブジェクトを入れたキーでは見つからなくなる)：キーに入れているのが文字列や数値などの組み込みの値だけなら、必要な変更はありません。文字列と等しくなるように`hash`と`eql?`を定義したクラスのオブジェクトを入れているときは、`table[[name.downcase]]`のように、すべてのキーで同じ種類の値を使ってください。v2.8.3も同じです。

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

- [v2系で動くコードの一部が構文エラーになり、nginxが起動しない](../../releases/v3.0.0.ja.md#v2系で動くコードの一部が構文エラーになりnginxが起動しない)：これも、スクリプトをコンパイルすると見つかります。エントリーの表に、コード、メッセージ、代わりの書き方があります。最初に確かめてほしいのは、ハンドラを終えるために書いた`next`です。

  ```ruby
  begin
    user = JSON.parse(Nginx::Request.new.body.to_s)
  rescue JSON::ParserError
    Nginx.return Nginx::HTTP_BAD_REQUEST
    return              # ends the handler on both; with "next" here, v3.0.0: syntax error, Invalid next
  end
  ```

- [String、Arrayなどのメソッドの結果が、mruby 4.1のものになる](../../releases/v3.0.0.ja.md#stringarrayなどのメソッドの結果がmruby-41のものになる)：エントリーに、結果の表があります。次のコマンドで、ほとんどの呼び出しが見つかります。

  ```sh
  grep -rnE '\(\?<[a-z_]|%["'\'']|\.(chars|l?strip!?|dump|inspect|step)([^a-z_]|$)|\.sort!? *(\{|do)|Kernel\.(puts|print|p)([^a-z_]|$)|Complex|(^|[^a-z_.])it([^a-z_]|$)' /path/to/scripts
  ```

  ```ruby
  sprintf("%d%", 50)                           # v2: 50%   v3.0.0: ArgumentError
  sprintf("%d%%", 50)                          # 50% on both
  "\u3042b".chars.size                         # v2: 2, the characters   v3.0.0: 4, the bytes
  "\u3042b".split("").size                     # 2 on both
  list.sort { |a, b| a[0] <=> b[0] }           # equal elements: v2: in their order   v3.0.0: in any order
  m = /(?<year>\d+)-(?<month>\d+)/.match(day)  # m[:year] on both; after /(?<year>\d+)/ =~ day, year is nil on v3.0.0
  ```
- [定数は、`remove_const`の後や`const_missing`があるときも、読むメソッドのクラスから探す](../../releases/v3.0.0.ja.md#定数はremove_constの後やconst_missingがあるときも読むメソッドのクラスから探す)：上の検索で、`const_missing`が見つかります。v2.7.22までのv2系と同じく、定義されていない定数を読むたびに呼ばれます。時間のかかる処理があるときは、その中で定数を設定してください。後の読み取りは、その定数を見つけます。

  ```ruby
  def self.const_missing(name)
    const_set(name, load_table(name))   # called once for each name on both
  end
  ```

  ほかに変えるものはありません。メソッドは、自分のクラスの定数を読みます。v2.8.3も同じです。

- [文字列の中の`"#@ivar"`、`"#@@cvar"`、`"#$global"`が変数を展開する](../../releases/v3.0.0.ja.md#文字列の中のivarcvarglobalが変数を展開する678)：ダブルクォートの文字列、ヒアドキュメント、バッククォートのコマンド、正規表現の中の`#@`と`#$`を探してください。次の検索はコメントも見つけます。見つけた行を1行ずつ読んでください。

  ```sh
  grep -rnE '#[@$]' /path/to/scripts
  ```

  ```ruby
  @id = 7
  Nginx.rputs "Ticket #@id"     # v2: Ticket #@id   v3.0.0: Ticket 7
  Nginx.rputs "Ticket \#@id"    # Ticket #@id on both
  Nginx.rputs 'Ticket #@id'     # Ticket #@id on both
  line =~ /^\#$/                # a line with only a "#" on both; with /^#$/, v3.0.0: syntax error
  ```

- [`$1`や`$&`などの特殊変数の値を、`$~`から読む](../../releases/v3.0.0.ja.md#1やなどの特殊変数の値をから読む678-1001)：`$~`への代入、`$10`以降の参照、`$1`、`$&`、`$+`を読む`String#gsub`、`#gsub!`、`#scan`のブロックを探してください。マッチの後に変数を読むだけのスクリプトは、書き換えなくてかまいません。v2.8.3もv3.0.0と同じです。この例の`v2`は、v2.7系です。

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

  これらのブロックの中で、正規表現を使うメソッドを呼ぶときは、その前にグループの値を変数に入れてください。メソッドの中のマッチで、`$1`などの値が変わるためです。この挙動はv2系と同じです。詳しい説明と、マッチに参加しなかったグループで`$~.begin`と`$~.end`が返す値は、[リリースノートの項目](../../releases/v3.0.0.ja.md#1やなどの特殊変数の値をから読む678-1001)にあります。

- [`String#gsub`と`#scan`のブロックの`$~`が、そのマッチを指す](../../releases/v3.0.0.ja.md#stringgsubとscanのブロックのがそのマッチを指す)：`String#gsub`、`#gsub!`、`#scan`のブロックで、`$~`と`Regexp.last_match`を探してください。どちらも、ブロックを呼び出したマッチのものになり、ブロックで取っておいた`$~`は、後でも自分のグループを持ちます。最初のマッチのグループの値が必要なブロックは、その値を変数に入れてください。v2.8.3も同じです。

  ```ruby
  # up to v2.8.2: "1a1a"   v2.8.3 and v3.0.0: "1a2b"
  Nginx.rputs "a1b2".gsub(/([a-z])(\d)/) { $~[2] + $~[1] }
  ```

- [`String#scan`が、マルチバイト文字の後で見落としていた空のマッチを見つける](../../releases/v3.0.0.ja.md#stringscanがマルチバイト文字の後で見落としていた空のマッチを見つける)：ほとんどのスクリプトでは、必要な変更はありません。空のマッチを数えるスクリプトと、保存した値と比べるスクリプトは、正しい数を受け取ります。v2.8.3も同じです。

- [マッチしなかったときの`MatchData#post_match`と`#pre_match`が`nil`になる](../../releases/v3.0.0.ja.md#マッチしなかったときのmatchdatapost_matchとpre_matchがnilになる)：正規表現がマッチしなかった`String#split`の後に、このどちらかを読むスクリプトでなければ、必要な変更はありません。そこでは`nil`が返ります。v2.8.3も同じです。
- [`String#sub`と`#gsub`の置換の後方参照が、マッチしたグループになる](../../releases/v3.0.0.ja.md#stringsubとgsubの置換の後方参照がマッチしたグループになる)：必要な変更はありません。`String#sub`と`#gsub`の置き換えの文字列の`\1`と`\k<name>`は、マッチしたグループになります。v2.8.3も同じです。

- [mruby-encodingか`MRB_UTF8_STRING`を使うビルドで、Hashを渡した`String#sub`と`#gsub`が、マッチした文字列の値で置き換える](../../releases/v3.0.0.ja.md#mruby-encodingかmrb_utf8_stringを使うビルドでhashを渡したstringsubとgsubがマッチした文字列の値で置き換える)：必要な変更はありません。デフォルトのビルドには影響しません。v2.8.4も同じです。
- [mruby-encodingか`MRB_UTF8_STRING`を使うビルドで、バイトでなく文字を数えるStringのメソッドが増える](../../releases/v3.0.0.ja.md#mruby-encodingかmrb_utf8_stringを使うビルドでバイトでなく文字を数えるstringのメソッドが増える)：ほとんどのスクリプトでは、必要な変更はありません。デフォルトのビルドには影響しません。このようなビルドでは、`sprintf`の`%s`の幅と精度が文字の数になります。バイト数のつもりで書いているスクリプトは、`bytesize`と`byteslice`で文字列をそろえるか切ってください。
- [Stringでも正規表現でもないパターンでは、いつも`String#gsub`が`TypeError`を発生させる](../../releases/v3.0.0.ja.md#stringでも正規表現でもないパターンではいつもstringgsubがtypeerrorを発生させる)：パターンが`nil`か数値になりうる`#gsub`のうち、`NoMethodError`を`rescue`しているものを探してください。`TypeError`を`rescue`するか、呼び出しの前にパターンを確かめてください。

- [最後のマッチと`$?`がハンドラの1回の実行に属する](../../releases/v3.0.0.ja.md#最後のマッチとがハンドラの1回の実行に属する)：自分のマッチや子プロセスが無いのに、`$~`、`$1`、`$&`、`Regexp.last_match`、`$?`を読むハンドラを探してください。`mruby_set`のハンドラの`$1`を読むcontentハンドラがその例です。文字列は、[`Nginx::Request#store`](../../class_and_method/README.md#nginxrequeststore---hash)かnginxの変数で渡してください。v2.8.0からのv2系でも、ほかのリクエストの値は見えません。ただし、同じリクエストの前のハンドラの値は、v2系ではまだ見えます。
- [自分自身を持つ`Array`、`Hash`、`Struct`を比べられる](../../releases/v3.0.0.ja.md#自分自身を持つarrayhashstructを比べられる678)：上の検索は`SystemStackError`を見つけます。書き換える必要があるのは、そうした比較の周りでこの例外を`rescue`するスクリプトだけです。v2.8.3も同じです。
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
- [String、数値、配列の`hash`が、v2.7.22とは別の数になる](../../releases/v3.0.0.ja.md#string数値配列のhashがv2722とは別の数になる561)：v2.7.22以前からアップグレードするときは、上の検索で見つかる`.hash`のうち、`key.hash % n`でサーバーを選ぶところと、その数を保存するところを確かめてください。キーの送り先が、アップグレードのときに1回変わることがあります。v2.8.0からのv2系は、v3.0.0と同じ数です。どのバージョンでも同じ数が必要なときは、`Digest::MD5.hexdigest(key)[0, 8].hex % n`を使ってください。
- [`Hash#default_proc=`がProcでないオブジェクトに`TypeError`を出す](../../releases/v3.0.0.ja.md#hashdefault_procがprocでないオブジェクトにtypeerrorを出す561)：上の検索で見つかります。`h.default_proc = proc { |hash, key| hash[key] = [] }`のように、Procを渡してください。
- [キーワード引数を受けるブロックに、キーワード引数を付けて`yield`すると動く](../../releases/v3.0.0.ja.md#キーワード引数を受けるブロックにキーワード引数を付けてyieldすると動く561)：変えるものはありません。この場合に備えて書いた`rescue ArgumentError`には、もう到達しません。v2.8.3も同じです。
- [ハンドラのコードで、ブロックや`for`の本体の中の`return`がコードを終える](../../releases/v3.0.0.ja.md#ハンドラのコードでブロックやforの本体の中のreturnがコードを終える561)：スクリプトで変えるものはありません。ハンドラのコードのトップレベルにあるブロックや`for`の本体の中の`return`は、もう`LocalJumpError`を起こしません。ハンドラは、コードが`return`の前に設定したレスポンスで答えます。v2系は500で答えていました。v2.7.0は、contentハンドラがそれまでに書いた出力とともに200で答えていました。`unexpected return (LocalJumpError)`のログのアラートは、この場合にはもう出ません。v2.8.3も同じです。
- [整数、浮動小数点数、シンボルに`instance_eval`や`instance_exec`を呼んだ後も、ハンドラの続きが動く](../../releases/v3.0.0.ja.md#整数浮動小数点数シンボルにinstance_evalやinstance_execを呼んだ後もハンドラの続きが動く)：変えるものはありません。ブロックの後のコードが動きます。v2.8.3も同じです。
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
- [出力フィルタの設定したステータスを、プロキシしたレスポンスでも送る](../../releases/v3.0.0.ja.md#出力フィルタの設定したステータスをプロキシしたレスポンスでも送る)：`proxy_pass`や`fastcgi_pass`などを使うlocationの出力ヘッダフィルタと出力ボディフィルタで、`Nginx.return`、`Nginx.send_header`、`Nginx.status_code=`、`Nginx.redirect`を探してください。v2.8.2までは、フィルタが何を設定しても、HTTP/1.1のクライアントにupstreamのステータスが届いていました。v3.0.0では、フィルタの設定したステータスが届きます。v2.8.3も同じですが、違いが1つあります。v2.8.3では、ステータスの後の`Nginx.return Nginx::DECLINED`が、そのステータスを取り消します。レスポンスによって`Nginx.return 403`を呼び、最後に`Nginx::DECLINED`を返すフィルタは、v2.8.3では200、v3.0.0では403を送ります。
- [出力フィルタのコードが例外を出すと、レスポンスを送らない](../../releases/v3.0.0.ja.md#出力フィルタのコードが例外を出すとレスポンスを送らない)：v2系の`error.log`で、出力ヘッダフィルタと出力ボディフィルタの`mrb_run failed`の行を探してください。フィルタのコードでは、例外を出しうる所を探してください。コードが`rescue`しない例外の後、v2系は、レスポンスをヘッダもボディも元のまま送ります。v3.0.0は、それを送らずに500を返します。ヘッダフィルタの`Nginx.rputs`のように、v3.0.0のフィルタで新しく例外を出すメソッド(下の一覧)も同じです。`Nginx::Filter#body`は10 MB以上のボディで例外を出すので、ボディフィルタを通る大きなダウンロードは500になります。upstreamから来たHEADへのレスポンスでは、フィルタの中のボディは空です。そのため、`JSON.parse`にボディを渡すフィルタは、HEADを使うヘルスチェックに500を返します。先に`f.body.empty?`を確かめてください。`server`のブロックに書いたフィルタは、404や502のようなnginx自身のページでも動きます。そのボディはHTMLです。何かを足すだけのフィルタは、例外を`rescue`して、レスポンスをそのまま送ってください。

  ```ruby
  # mruby_output_body_filter_code
  f = Nginx::Filter.new
  begin
    f.body = f.body.gsub("http://", "https://")
  rescue ArgumentError   # a body of 10 MB or more goes on as it came; without the rescue: v2: the body as it was   v3.0.0: 500 without it
  end
  ```

  10 MB以上になりうるファイルは、ボディフィルタの無いlocationから送ってもかまいません。クライアントに届くページは、500の`error_page`で決められます。
- [出力ボディフィルタは、upstreamのHEAD、204、304のレスポンスで、空のボディを受け取る](../../releases/v3.0.0.ja.md#出力ボディフィルタはupstreamのhead204304のレスポンスで空のボディを受け取る)：upstreamの前に置いた出力ボディフィルタを探してください。HEADへのレスポンス、204、304では、`Nginx::Filter#body`が空の文字列になります。v2系ではNULバイトの文字列でした。ボディが必要なフィルタは、空かどうかを確かめてください。フィルタがボディを設定すると、HEADへのレスポンスに`Content-Length`が付きません。そこから長さを読むクライアントや監視は、GETを送るか、フィルタの無いlocationに送ってください。v2.8.3も同じです。

  ```ruby
  # mruby_output_body_filter_code
  f = Nginx::Filter.new
  f.body = "[" + f.body + "]" unless f.body.empty?   # nothing to change in the response to HEAD, a 204 or a 304
  ```
- [出力ボディフィルタは、`Content-Length`より短く終わったFastCGIのレスポンスには動かない](../../releases/v3.0.0.ja.md#出力ボディフィルタはcontent-lengthより短く終わったfastcgiのレスポンスには動かない)：`error.log`で`upstream prematurely closed FastCGI`と`the response of the upstream ended after`を探し、`Content-Length`を誤って付けるアプリケーションを直してください。`fastcgi_cache`を使うlocationでは、`fastcgi_cache_key`に`$request_method`を入れてください。v2.8.3も同じです。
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

- [`Dir`をmrubyのコアgemが定義するようになり、閉じた`Dir`が`RuntimeError`でなく`IOError`を出す](../../releases/v3.0.0.ja.md#dirをmrubyのコアgemが定義するようになり閉じたdirがruntimeerrorでなくioerrorを出す559)：上の検索で、`RuntimeError`が見つかります。そのうち、閉じることのある`Dir`か、`Dir`を閉じるブロックを付けた`Dir.open`の例外をrescueしているものを見てください。v2.8.3も`IOError`を出します。

  ```ruby
  d = Dir.open(path)
  d.close
  begin
    d.read
  rescue RuntimeError            # v2.7: rescued   v2.8.3 and v3.0.0: not rescued (IOError)
  end
  begin
    d.read
  rescue IOError, RuntimeError   # rescued on both
  end
  ```

- [`ENV`をmrubyのコアgemが定義するようになり、`ENV.to_hash`が無くなり、`ENV`が`Enumerable`になる](../../releases/v3.0.0.ja.md#envをmrubyのコアgemが定義するようになりenvto_hashが無くなりenvがenumerableになる766)、[`Process`をmrubyのコアgemが定義するようになり、`Process.fork`、`Kernel#fork`、`Kernel#system`が無くなる](../../releases/v3.0.0.ja.md#processをmrubyのコアgemが定義するようになりprocessforkkernelforkkernelsystemが無くなる766)、[ハンドラの中の`exit`が、ワーカープロセスを終わらせずに`SystemExit`を出す](../../releases/v3.0.0.ja.md#ハンドラの中のexitがワーカープロセスを終わらせずにsystemexitを出す766)、[引数なしの`sleep`が`ArgumentError`を出す](../../releases/v3.0.0.ja.md#引数なしのsleepがargumenterrorを出す766)、[既定のビルドが、mruby-vedisの`Vedis`とmruby-localmemcacheの`Cache`を含まなくなる](../../releases/v3.0.0.ja.md#既定のビルドがmruby-vedisのvedisとmruby-localmemcacheのcacheを含まなくなる766)：次のコマンドで、挙動の変わる呼び出しを探します。

  ```sh
  grep -rnE 'to_hash|fork|system|to_int|Status\.new|exit!|(^|[^_.])exit|sleep *($|[;)}])|Vedis|Cache([^a-z]|$)' /path/to/scripts
  ```

  ```ruby
  ENV.to_hash               # v3.0.0: NoMethodError
  ENV.to_h                  # v2.8.3 and v3.0.0: the Hash   v2.7: NoMethodError
  ENV.keys.each_with_object({}) { |k, h| h[k] = ENV[k] }   # the Hash on both
  exit                      # v2: ends the worker process   v3.0.0: SystemExit, the handler answers 500
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE              # 503 on both; the code then runs to its end
  sleep                     # v2: waits until a signal comes   v3.0.0: ArgumentError
  ```

  `fork`と`system`を使う処理は、ほかのプロセスをnginxの外で起動する形に変えてください。すべてのワーカーが`Cache`で共有していたカウンタなどの小さな値は、[`mruby_shared_dict`](../../directives/README.md#mruby_shared_dict)に置いてください。nginxを止めると、中身は消えます。

  ```nginx
  mruby_shared_dict stats 1m;    # in the http block

  # v2: c = Cache.new(:namespace => "stats"); s = Nginx::Var.new.status; c[s] = (c[s].to_i + 1).to_s
  mruby_log_handler_code 'Nginx::SharedDict["stats"].incr Nginx::Var.new.status.to_s';
  ```

  `Vedis`と`Cache`のほかのデータは、Redisか自分で用意したストアに置くか、`build_config.rb`のそのgemの行のコメントを外してください。いまの`Vedis`のgemは、キーを書いたとおりに読みます([v2.8.3のリリースノート](https://github.com/matsumotory/ngx_mruby/blob/v2.x/docs/releases/v2.8.3.ja.md))。`v["'10.0.0.1'"]`は、`v["10.0.0.1"]`に変えてください。引用符で囲んだままだと、例外も出ずに「見つからない」になります。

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

- [`StringIO`が、`each`と`readlines`の上限0、数でない上限、大きすぎる上限、読めないオブジェクトの`eof?`に例外を出す](../../releases/v3.0.0.ja.md#stringioがeachとreadlinesの上限0数でない上限大きすぎる上限読めないオブジェクトのeofで例外を出す)：上の検索で見つかったスクリプトで、上限を渡している`each`、`each_line`、`readlines`、`gets`を確かめてください。リクエストから受け取った上限は、渡す前に確かめます。0は`ArgumentError`、大きすぎる数は`RangeError`になります。v2.8.4も同じです。

  ```ruby
  n = params["n"].to_i
  return [400, {}, []] unless (1..4096).include?(n)     # in the method call of the application
  env["rack.input"].each(n) { |part| digest << part }   # 0: no end up to v2.8.3   v3.0.0: ArgumentError
  ```

- [`IPSocket.pton`が、NULを含むアドレスに`ArgumentError`を出す](../../releases/v3.0.0.ja.md#ipsocketptonがnulを含むアドレスにargumenterrorを出す)：上の検索で、`IPSocket.pton`が見つかります。NULを含みうる値を渡すところでは、`ArgumentError`をrescueしてください。このメソッドは、アドレスではないほかの文字列には、これまでも`ArgumentError`を出しています。v2.8.3も同じです。

- [`String#to_f`と`Float`が、長い数の文字を最後まで読む](../../releases/v3.0.0.ja.md#stringto_fとfloatが長い数の文字を最後まで読む)：`to_f`と`Float(`を検索してください。80文字より短い文字列の結果は変わりません。リクエストの数を検査した後は、文字列ではなく、`amount.to_s`のように、検査した数を渡してください。v2.8.3も同じです。

- [`Float("0")`が0.0を返す](../../releases/v3.0.0.ja.md#float0が00を返す)：必要な変更はありません。v2.8.3も同じです。例外が出ることを使って0を断っていたスクリプトでは、数を0と比べてください。

- [`Time.gm`が、-100年以前の一部の年でも、正しい日を返す](../../releases/v3.0.0.ja.md#timegmが-100年以前の一部の年でも正しい日を返す)：必要な変更はありません。v2.8.3も同じです。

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

  リクエストごとに変わる名前は、setterを呼ばずに、変数に入れてください。nginxが、ワーカーを止めずに、`resolver`で名前を解決します。nginxは値が指すサーバーに接続するので、変数に入れる前に値を確かめてください。

  ```nginx
  server {
      resolver 192.0.2.53;    # the address of your DNS server
      set $app_server "";     # in the server block, so that it runs before the handler

      location / {
          mruby_rewrite_handler_code '
              server = Userdata.new("redis_data_key").redis.get("backend:" + Nginx::Request.new.hostname).to_s
              if server =~ /\A[0-9A-Za-z.-]+:\d+\z/
                Nginx::Var.new.app_server = server    # v2: u.server = server
                Nginx.return Nginx::DECLINED
              else
                Nginx.return Nginx::HTTP_BAD_GATEWAY
              end
          ';
          proxy_set_header Host $host;                # without this line, the upstream gets the name in $app_server
          proxy_pass http://$app_server;
      }
  }
  ```

- [`Nginx::Upstream#server=`と`Nginx::Stream::Connection#upstream_server=`が、呼び出したリクエストやセッションのserverを決める](../../releases/v3.0.0.ja.md#nginxupstreamserverとnginxstreamconnectionupstream_serverが呼び出したリクエストやセッションのserverを決める)：上の検索で、2つのセッターが見つかります。リクエストやセッションによってserverを選び、一部でだけセッターを呼ぶハンドラを探してください。残りのリクエストやセッションは、v2系でもv3.0.0でも、ワーカーが最後に設定したserverに行くので、そこでもserverを設定してください。すべてのリクエストでserverを設定するハンドラは、変更しなくてかまいません。v2.8.3も同じです。

  ```ruby
  servers = { "a.example.com" => "192.0.2.1:80", "b.example.com" => "192.0.2.2:80" }
  u = Nginx::Upstream.new "backend"
  u.server = servers[Nginx::Request.new.hostname] || "192.0.2.3:80"   # a server for every request
  ```
- [`zone`のあるupstreamでは、`Nginx::Upstream#server`と`Nginx::Stream::Connection#upstream_server`が、呼び出したときのupstreamのserverを返す](../../releases/v3.0.0.ja.md#zoneのあるupstreamではnginxupstreamserverとnginxstreamconnectionupstream_serverが呼び出したときのupstreamのserverを返す)：`zone`と`resolve`のあるupstreamについて、`Nginx::Upstream`か`Nginx::Stream::Connection`のオブジェクトを作り、待った後に`server`か`upstream_server`を読むハンドラを探してください。v3.0.0では、そのときにupstreamにあるserverが返ります。名前を解決できない間は`nil`です。v2.8.3も同じです。

  ```ruby
  u = Nginx::Upstream.new "backend"
  Nginx::Async.sleep 100
  server = u.server          # nil while the upstream has no server
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE if server.nil?
  ```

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

  `Dir.mktmpdir`の代替は、[auto-sslのmrbgemと、それと一緒に入っていたクラス](../install/README.md#auto-sslのmrbgemとそれと一緒に入っていたクラス)にあります。`HttpRequest`と`SimpleHttp`の代わりには、`proxy_pass`を書いた`internal`のlocationを通して、`Nginx::Async::HTTP.sub_request`でAPIを呼んでください。オプションの`method:`、`body:`、`headers:`を使えます。ハンドラが待つ間も、ワーカーはほかのリクエストに応答します。書き方は[ハンドラからHTTPのAPIを呼ぶ](../guides/http-api.md)にあります。ほかの定数に必要なgemは`conf.gem`で追加します。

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

  結果を設定しないmrubyのaccessハンドラのあるロケーションで、例外を出すことのある`mruby_set`のコードも探してください。v2.8.3は500で応答しますが、v3.0.0では変数が空のままリクエストが続きます。失敗したときにリクエストを断らなければならない確認は、accessハンドラに書いてください。

- [`Nginx::DECLINED`のような0より小さい戻り値は、ハンドラがその前に書いた文字を捨てる](../../releases/v3.0.0.ja.md#nginxdeclinedのような0より小さい戻り値はハンドラがその前に書いた文字を捨てる)：`Nginx.rputs`か`Nginx.echo`を呼んでから、`Nginx::DECLINED`か、ほかの0より小さい値を返すハンドラを探してください。v2系では、そのリクエストで次に文字を書くmrubyのハンドラが、前の文字を自分の文字の前に付けて送ります。v3.0.0では、前の文字を捨てます。後のハンドラのレスポンスに必要な文字は、リクエストのstoreに置いてください。

  ```ruby
  # in an access handler
  Nginx.rputs "first line\n"                          # v2: in front of the text of the content handler   v3.0.0: not sent
  Nginx::Request.new.store[:first] = "first line\n"   # v3.0.0
  Nginx.return Nginx::DECLINED
  ```

  ```ruby
  # in the content handler, on v3.0.0
  Nginx.rputs Nginx::Request.new.store[:first].to_s + "second line\n"
  ```

- [`Nginx::Async.sleep`で待つ`mruby_set`のハンドラが変数を設定し、リクエストが先へ進む](../../releases/v3.0.0.ja.md#nginxasyncsleepで待つmruby_setのハンドラが変数を設定しリクエストが先へ進む715)：`mruby_set`と`mruby_set_code`で`Nginx::Async.sleep`を探してください。sleepの後に`Nginx.return`でリクエストを終えていたコードは、そのステータスを後のハンドラから返してください。例えば、変数を読むrewriteハンドラから返します。

- [`mruby_set`のハンドラの1つが`Nginx::Async.sleep`で待つときも、それぞれが動き、自分の変数を設定する](../../releases/v3.0.0.ja.md#mruby_setのハンドラの1つがnginxasyncsleepで待つときもそれぞれが動き自分の変数を設定する)：`mruby_set`か`mruby_set_code`が2つ以上あり、そのうちの1つが`Nginx::Async.sleep`を呼ぶlocationを探してください。v2.8.2までのv2系では、その値が、最後のディレクティブの変数に入っていました。v3.0.0では、本来の変数から読んでください。後のフェーズは、すべてのハンドラが終わってから動きます。

  ```nginx
  mruby_set_code $a 'Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED; "A"';   # v2.8.2: $a is empty   v3.0.0: "A"
  mruby_set_code $b '"B"';                                                        # v2.8.2: $b is "A"     v3.0.0: "B"
  ```

- [`mruby_set`の変数が、コードが待つ間は前の値のままで、ステータスのあるときにコードが`nil`を返すと空になる](../../releases/v3.0.0.ja.md#mruby_setの変数がコードが待つ間は前の値のままでステータスのあるときにコードがnilを返すと空になる)：`mruby_set`か`mruby_set_code`の変数でリクエストを断る`if`を探してください。ステータスを設定して`nil`を返すコードは、前の`set`が変数に値を設定していると、v2.8.3まではリクエストを断っていました。文字列を返すか、accessハンドラで断ってください。v2.8.4も、v3.0.0と同じ動きです。

  ```nginx
  set $deny 1;
  mruby_set_code $deny 'Nginx.return 403; nil';   # v2.8.3: $deny is "1"   v3.0.0: empty
  mruby_set_code $deny '"1"';                     # "1" on both
  if ($deny) { return 403; }
  ```

- [結果なしで終わるrewriteハンドラとserver rewriteハンドラが、次のフェーズのハンドラへ進む](../../releases/v3.0.0.ja.md#結果なしで終わるrewriteハンドラとserver-rewriteハンドラが次のフェーズのハンドラへ進む720)：`Nginx.return`無しか`Nginx.return Nginx::OK`で終わることのある`mruby_rewrite_handler*`と`mruby_server_rewrite_handler*`のハンドラを見てください。v2系では、nginxはこのリクエストに応答せずに終えていました。v3.0.0では、リクエストはlocationのcontentへ進みます。リクエストを終えるハンドラは、意図するステータスを返してください。

  ```ruby
  # mruby_rewrite_handler_code
  Nginx::Var.new.set "backend", "a"          # no result: v2 sends no response   v3.0.0 goes on
  Nginx.return Nginx::HTTP_FORBIDDEN if deny # 403 on both
  ```

- [ハンドラが応答なしでリクエストを終えると、nginxは接続を閉じる](../../releases/v3.0.0.ja.md#ハンドラが応答なしでリクエストを終えるとnginxは接続を閉じる)：`mruby_post_read_handler*`、`mruby_server_rewrite_handler*`、`mruby_rewrite_handler*`、`mruby_access_handler*`で、300未満で200、201、204のどれでもないステータスの`Nginx.return`を探してください。何も出力しないこのようなハンドラは、応答なしでリクエストを終え、クライアントの接続は閉じます。リクエストを先へ進めるには`Nginx::DECLINED`を返し、応答するにはテキストを書いてください。最後の`Nginx.return`が使われるので、リクエストを断ることもあるハンドラでは、[Nginx.return](../../class_and_method/README.md#nginxreturnnginx_status_code)の例のように`if`と`else`に分けてください。v2.8.4も接続を閉じます。

  ```ruby
  # mruby_access_handler_code
  Nginx.return 202                           # v2.8.3: no response, and the connection stays open   v3.0.0: the connection closes

  Nginx.rputs "accepted"                     # v3.0.0: 202 with the text
  Nginx.return 202
  ```

- [ハンドラが`Nginx::DONE`で終えるリクエストは、サブリクエストとともに終わる](../../releases/v3.0.0.ja.md#nginxdoneで終えるリクエストはサブリクエストとともに終わる)：ハンドラで、`Nginx::DONE`と、自分で呼ぶ`Fiber.yield`を探してください。どちらも応答を返しません。リクエストを先へ進めるには`Nginx::DECLINED`を、ボディの無い応答には`Nginx::HTTP_NO_CONTENT`を返してください。リクエストを断ることもあるハンドラでは、上の項目と同じように`if`と`else`に分けます。v2系では、v2.8.4から、contentハンドラがこのように終わるサブリクエストが終わります。

- [`Nginx::Async::HTTP.sub_request`がcontentハンドラで、`Nginx::Async.sleep`の後でも動く](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestがcontentハンドラでnginxasyncsleepの後でも動く722)：`mruby_content_handler*`のコードで、`sub_request`の周りの`RuntimeError`の`rescue`を探して削除してください。呼び出しはレスポンスを返します。

  ```ruby
  Nginx::Async.sleep 100
  res = Nginx::Async::HTTP.sub_request "/backend"   # v2.7.3: RuntimeError, 500   v3.0.0: the response
  Nginx.rputs res.body
  ```

- [`Nginx::Async::HTTP.sub_request`で待つハンドラが、コードを1回だけ実行し、待たないときと同じように終わる](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestで待つハンドラがコードを1回だけ実行し待たないときと同じように終わる722)：ほとんどのスクリプトでは、変えるものはありません。v3.0.0では、`sub_request`を呼ぶaccessハンドラとpost_readハンドラは、リクエストにつき1回だけ動きます。サブリクエストの後にコードがもう一度動くことに頼っていた処理は、サブリクエストのレスポンスを使える呼び出しの後に書いてください。v2.8.3も、コードを1回だけ実行します。

- [UDPのstreamのセッションがコードを1回だけ実行し、コードが待っている間に届いたデータグラムでは始め直さない](../../releases/v3.0.0.ja.md#udpのstreamのセッションがコードを1回だけ実行しコードが待っている間に届いたデータグラムでは始め直さない727)：`listen ... udp`のサーバーのコードで`Nginx::Stream::Async.sleep`を探してください。v3.0.0では、コードはセッションにつき1回だけ動き、sleepの間に届いたデータグラムでは始め直しません。v2.7.5も同じです。
- [`worker_shutdown_timeout`が切れたときに待っているstreamのセッションが、そこで終わる](../../releases/v3.0.0.ja.md#worker_shutdown_timeoutが切れたときに待っているstreamのセッションがそこで終わる727)：変えるものはありません。`worker_shutdown_timeout`がある設定で、タイムアウトが切れたときにまだsleepしているstreamのセッションは、sleepの後のコードを実行せずに終わります。
- [nginxのリロードの間に待っていたUDPのstreamのセッションは、応答を送らずに捨てる](../../releases/v3.0.0.ja.md#nginxのリロードの間に待っていたudpのstreamのセッションは応答を捨てる)：変えるものはありません。nginxがリロードする間にセッションがsleepしているUDPのクライアントには、これまでと同じく応答が届きません。`error.log`には、`sendmsg() failed`の代わりに`info`のレベルの行が出ます。v2.8.4も同じです。
- [ポートを返すメソッドが、`listen unix:`では0を返す](../../releases/v3.0.0.ja.md#ポートを返すメソッドがlisten-unixでは0を返す)：`listen unix:`のあるserverで、`mruby_stream*`と`mruby_ssl_handshake_handler*`のコードから、`local_port`と`remote_port`を探してください。どちらも0を返します。v2系とv3.0.0の両方でこのような接続を見分けるには、`Nginx::Stream::Connection.remote_ip`が`"unix:"`で始まるかどうかを確かめてください。v2.8.3も同じです。
- [ローカルのURIへの`Nginx.redirect`が、ハンドラが終わったときに効く](../../releases/v3.0.0.ja.md#ローカルのuriへのnginxredirectがハンドラが終わったときに効く728)：ハンドラで、パスを渡す`Nginx.redirect`を探してください。v3.0.0では、呼び出しの後のコードがリダイレクト先より先に動き、書いた出力と設定したステータスはクライアントへ送られません。そのコードが設定したレスポンスのヘッダと、変えたリクエストの引数は、リダイレクト先に届きます。1つのハンドラが2回呼ぶと、v3.0.0では最後の呼び出し、v2.8.3では最初の呼び出しが効きます。呼び出しの後で、毎回`return`してください。

  ```ruby
  Nginx.redirect "/backend"
  Nginx.rputs "fallback"       # v2: sent with the answer of /backend   v3.0.0: not sent, warn line
  return                        # leave the handler when the code after the call should not run
  ```
- [引数の`to_s`がString以外を返すと、`Nginx.rputs`、`Nginx.echo`、`Nginx.redirect`、`Nginx::Filter#body=`が`TypeError`を出す](../../releases/v3.0.0.ja.md#引数のto_sがstring以外を返すとnginxrputsnginxechonginxredirectnginxfilterbodyがtypeerrorを出す776)：これらのメソッドと`Nginx::Filter#output`に、Stringでない引数を渡す呼び出しを探してください。その引数は、String、`nil`、`to_s`がStringを返す値のどれかに替えてください。v2.7.6も同じです。
- [`mruby_set`のハンドラでは`Nginx::Async::HTTP.sub_request`が`RuntimeError`を出す](../../releases/v3.0.0.ja.md#mruby_setのハンドラではnginxasynchttpsub_requestがruntimeerrorを出す735)：`mruby_set`と`mruby_set_code`で、`Nginx::Async::HTTP.sub_request`を探してください。v2系で応答を返したり、リクエストを終えたりできた呼び出しが、v3の`mruby_set`のコードで例外になり、コードが例外で終わると、それが呼び出しの例外でも別の例外でも、リクエストは500になります。この呼び出しは、`Nginx::Async::HTTP.sub_request`、パスを渡した`Nginx.redirect`、`Nginx.rputs`、`Nginx.echo`と、`SystemExit`でコードが終わったときの`exit`です。ホスト名を渡した`Nginx::Upstream#server=`のように、v2系では動くか何もしなかった呼び出しの後でも、同じように500になるものがあります。すべての一覧は[mruby_set](../../directives/README.md#mruby_set-and-mruby_set_code)にあります。これらの呼び出しを囲む`rescue`も探してください。`Nginx.redirect("/denied") rescue nil`のように、例外を捕まえて例外なしで終わるコードは、v2.8.3ではリクエストを断りますが、v3.0.0ではリクエストがupstreamへ進みます。ほかの例外では、ステップの多すぎる検索の`RegexpError`を除いて、変数が空になり、その後のコードが動かないまま、リクエストが続きます。v3で新しく出る例外では、v2.8.3は後のコードを動かすので、そこでリクエストを断れます。`mruby_set`のコードで、v3.0.0で例外になるとこの手引きが書いている呼び出しを探してください。`Cache`、`Vedis`、`ENV.to_hash`、`system`、`String#valid_encoding?`、privateのメソッドの外からの呼び出し、Floatの`&`、`sort`のブロックの中の`Nginx::Async.sleep`などです。`sub_request`は、サブリクエストを待てるrewriteかaccessのハンドラで呼び、`Nginx::Var#set`で変数を設定してください。リクエストを断るコードは、accessハンドラに書きます。

  ```nginx
  # v2: the code of mruby_set refuses the request   v3.0.0: 500 for every request
  mruby_set_code $plan '
    Nginx::Async::HTTP.sub_request "/auth"
    auth = Nginx::Async::HTTP.last_response
    Nginx.return Nginx::HTTP_FORBIDDEN if auth.status != 200
    auth.headers["X-Plan"]
  ';
  proxy_set_header X-Plan $plan;

  # v3.0.0: the access handler refuses it and sets the variable
  set $plan "";
  mruby_access_handler_code '
    auth = Nginx::Async::HTTP.sub_request "/auth"
    if auth.status == 200
      Nginx::Var.new.plan = auth.headers["X-Plan"]
    else
      Nginx.return Nginx::HTTP_FORBIDDEN
    end
  ';
  proxy_set_header X-Plan $plan;
  ```

- [`Nginx::Async::HTTP.last_response`が、レスポンスヘッダの前に終わったサブリクエストのステータスと空のボディを返す](../../releases/v3.0.0.ja.md#nginxasynchttplast_responseがレスポンスヘッダの前に終わったサブリクエストのステータスと空のボディを返す915)：`Nginx::Async::HTTP.last_response`、または`Nginx::Async::HTTP.sub_request`が返すレスポンスを読み、ステータスが0かを調べているコードや、失敗したサブリクエストの後に前のサブリクエストのステータス、ヘッダ、ボディを使っているコードを探してください。upstreamに接続できないか`proxy_read_timeout`までに応答が無いサブリクエストや、nginxが`return 404;`で応答するサブリクエストのように、レスポンスヘッダの前に終わったサブリクエストについて、v3.0.0は、nginxがそのサブリクエストを終えたときのステータス、空のボディ、サブリクエスト自身のヘッダを返します。nginxがそのサブリクエストを100以上のステータスで終えていないときは、500を返します。v2.7.18も、444のほかは同じです。サブリクエストのlocationが`return 444;`か`Nginx.return Nginx::HTTP_CLOSE`で終わると、v2.8.3ではハンドラがステータス444を受け取り、v3.0.0ではnginxがクライアントの接続を閉じます。そのlocationでは、403のような別のステータスを返してください。
- [`Nginx::Async::HTTP.sub_request`が、ボディも`Content-Length`も無いGETを送る](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestがボディもcontent-lengthも無いgetを送る)：サブリクエストのlocationの先のサービスが、サブリクエストからクライアントのボディか`Content-Length`を読んでいなければ、対応は不要です。読んでいるときは、どちらも届かなくなるので、必要な値を`sub_request`のクエリで渡してください。v2.8.2も同じです。
- [サブリクエストのupstreamに、クライアントの`Content-Length`と`Transfer-Encoding`が届かない](../../releases/v3.0.0.ja.md#サブリクエストのupstreamにクライアントのcontent-lengthとtransfer-encodingが届かない)：`Nginx::Async::HTTP.sub_request`に渡すlocation、その呼び出しをするリクエストのlocation、`server`ブロックで、`$content_length`、`$http_content_length`、`$http_transfer_encoding`と、クライアントのボディの長さを変数に入れるRubyのコードを探してください。どれも無ければ、対応は不要です。この3つのどれかを`Content-Length`か`Transfer-Encoding`として渡す`proxy_set_header`と`grpc_set_header`は消してください。正しい行はnginxが自分で付けます。サブリクエストのlocationでは、rewriteフェーズより後のディレクティブは、この3つを空の値として読みます。クライアントのリクエストのlocationでは、クライアントがボディをチャンクで送ると、`$http_content_length`と`$http_transfer_encoding`は、nginxが送るボディと合いません。サブリクエストのlocationでは、長さを写した変数を送る行も消してください。例えば、`set $length $content_length;`があるときの`proxy_set_header Content-Length $length;`です。この行があると、upstreamには、届かないボディの長さが届きます。v3.0.0では、呼び出しの前に何も`$content_length`を使っていなくても届きます。長さが要るサービスには、別の名前かクエリで渡してください。`method:`、`body:`、`headers:`の無い呼び出しでは、v2.8.3も同じです。v3.0.0の呼び出しは、ボディも送れます。

  ```ruby
  # v2 and v3.0.0: the service reads the length in the query
  Nginx::Async::HTTP.sub_request "/check", "length=#{Nginx::Var.new.content_length}"
  # v3.0.0: the location gets a request with this body and its length
  Nginx::Async::HTTP.sub_request "/check", nil, method: "POST", body: body
  ```

- [`Nginx::Async::HTTP.sub_request`と`Nginx::Async::HTTP.last_response`が、upstreamへのサブリクエストのボディ全体を持つ](../../releases/v3.0.0.ja.md#nginxasynchttpsub_requestとnginxasynchttplast_responseがupstreamへのサブリクエストのボディ全体を持つ1040)：`proxy_pass`などのupstreamを使うlocationについて、`Nginx::Async::HTTP.sub_request`が返すレスポンスか`Nginx::Async::HTTP.last_response`のボディを読み、そのボディが切れたり空だったりするために、つなぎ合わせたり、やり直したり、長さを調べたりしているコードを探してください。v3.0.0は、そのlocationの出力のボディフィルタを通った後のボディ全体を返すので、そのようなコードは外せます。出力のボディフィルタがあるlocationから、upstreamが送ったバイト列を受け取りたいハンドラは、そのフィルタの無いlocationへサブリクエストを送ってください。メモリページ1つ分より大きいレスポンスには、サブリクエストのlocationで`subrequest_output_buffer_size`を大きくしてください。v2.8.2も同じです。
- [キーに`:method`、`:body`、`:headers`のどれかを持つクエリのHashは、`Nginx::Async::HTTP.sub_request`のオプションになる](../../releases/v3.0.0.ja.md#キーにmethodbodyheadersのどれかを持つクエリのhashはnginxasynchttpsub_requestのオプションになる1047)：`Nginx::Async::HTTP.sub_request`の2つ目の引数に、シンボルのキーの`:method`、`:body`、`:headers`のどれかを持つHashを渡す呼び出しを探してください。波括弧の無い書き方も含みます。キーを文字列で書くか、クエリを文字列で渡してください。どちらも、v2系で同じクエリになります。

  ```ruby
  Nginx::Async::HTTP.sub_request "/x", { "method" => "a" }   # /x?method=a on v2 and v3.0.0
  ```
- [サブリクエストの後の2回目の`Nginx::Async`の処理と、sleepに続くサブリクエストの後のレスポンスの書き込みが、v2.7.18の`RuntimeError`を出さずに動く](../../releases/v3.0.0.ja.md#サブリクエストの後の2回目のnginxasyncの処理とsleepに続くサブリクエストの後のレスポンスの書き込みがv2718のruntimeerrorを出さずに動く722-915)：`sub_request`の後の2回目の`Nginx::Async::HTTP.sub_request`か`Nginx::Async.sleep`と、rewriteハンドラかaccessハンドラで`Nginx::Async.sleep`に続く`sub_request`の後の`Nginx.rputs`か`Nginx.echo`を囲む、`RuntimeError`の`rescue`を探してください。v2.7.18とv2.7.19はそこで例外を出しますが、v3.0.0は2回目の処理を動かし、レスポンスを書きます。そのため`rescue`には入らず、リクエストは500でなくハンドラの応答を受け取ります。その`rescue`は削除してください。両方の系列で動かすスクリプトでは残してもかまいません。例外を避けるためだけにサブリクエストの後で処理を次へ渡していたハンドラは、自分でレスポンスを書けます。
- [`Fiber.yield`が例外になった待ちの後の待ちが、早く終わらない](../../releases/v3.0.0.ja.md#fiberyieldが例外になった待ちの後の待ちが早く終わらない)：ほとんどのスクリプトでは、変えるものはありません。`Nginx::Async.sleep`と`Nginx::Async::HTTP.sub_request`は、`Array#rindex`のような、Cで書いたメソッドが呼ぶブロックの外で呼んでください。その中の待ちは`FiberError`になります。v2.8.3も同じです。ただし、`sort`と`sort!`のブロックでは、v2系は待てますが、v3.0.0は待てません。代わりに`sort_by`のブロックで待ってください。

  ```ruby
  # load(name) calls Nginx::Async.sleep and returns a number
  names.sort { |a, b| load(a) <=> load(b) }   # v2: the sorted names   v3.0.0: FiberError, the client gets 500
  names.sort_by { |name| load(name) }         # the sorted names on both
  ```
- [`mruby_set`の値をStringに変換できないと500で応答する](../../releases/v3.0.0.ja.md#mruby_setの値をstringに変換できないと500で応答する735)：コードがString以外の値を返しうる`mruby_set`と`mruby_set_code`を探し、Stringを返すようにしてください。
- [正規表現の`if`が、`mruby_set`の空の変数を、空の値として読む](../../releases/v3.0.0.ja.md#正規表現のifがmruby_setの空の変数を空の値として読む)：`~`、`~*`、`!~`、`!~*`を使い、`mruby_set`か`mruby_set_code`の変数を比べる`if`を探してください。v2.8.3までは、コードが`nil`を返すか例外で終わると、PCRE1か10.40より前のPCRE2のnginxで、このような`if`が500を返していました。v3.0.0では、空の値を比べます。v2.8.4も同じです。値の無いリクエストを先へ進めてはいけない所では、`if ($user = "") { return 403; }`のような確認を、その`if`の前に置いてください。

  ```nginx
  mruby_set_code $user 'Nginx::Request.new.headers_in["X-User"]';
  if ($user ~ "^guest") { return 403; }   # without X-User   v2.8.3: 500   v3.0.0: the request goes on
  ```

- [logハンドラでは、ローカルのURIへの`Nginx.redirect`が`RuntimeError`を出す](../../releases/v3.0.0.ja.md#logハンドラではローカルのuriへのnginxredirectがruntimeerrorを出す770)：`mruby_log_handler`と`mruby_log_handler_code`のコードで、パスを渡す`Nginx.redirect`を探し、その呼び出しをrewrite、access、contentのどれかのハンドラへ移してください。v2.8.3も同じです。
- [ハンドラが設定したステータスで出力を送り、`error_page`は効かない](../../releases/v3.0.0.ja.md#ハンドラが設定したステータスで出力を送りerror_pageは効かない779-783)：ハンドラのコードで、`Nginx.rputs`か`Nginx.echo`の前と後に呼ぶ`Nginx.return`、`Nginx.send_header`、`Nginx.status_code=`を探してください。そのハンドラのロケーションにある`error_page`も探してください。v3.0.0では出力をそのステータスで送り、そのステータスの`error_page`は効きません。

  ```ruby
  # v2: nginx's 401 page, or the page of an error_page for 401   v3.0.0: 401 with the JSON
  Nginx.rputs '{"error":"no key"}'
  Nginx.return Nginx::HTTP_UNAUTHORIZED
  ```

  `Nginx.rputs`が無ければ、どちらのバージョンもnginxの401のページか、`error_page`のページを返します。nginxのページや`error_page`に頼っていたハンドラは、出力を書かずにステータスを設定してください。出力の後に301、302、303、307、308を設定したとき、`Location`は、スクリプトが`Nginx::Headers_out`で設定した場合だけ付きます。出力の後の200未満のステータスでは500を返します。最初の出力の前に設定したステータスにも、v3.0.0では同じ規則を当てます。v2系は出力を200で送りました。200で送るつもりのハンドラは、出力の後に`Nginx.return Nginx::HTTP_OK`を呼び、ステータスを200に戻してください。`run`で動かすRackのアプリケーションも同じです。201、405、422では、v2系は空のボディかnginxのページを送りましたが、v3.0.0はアプリケーションのボディを送ります。`Nginx::HTTP_CLOSE`(444)では、出力の前でも後でも何も送らずに接続を閉じます。出力の後の444はv2系と同じです。v2系は、444の後に書いた出力を200で送りました。
- [contentハンドラのボディを、自分の応答のヘッダが出たときだけ送る](../../releases/v3.0.0.ja.md#contentハンドラのボディを自分の応答のヘッダが出たときだけ送る)：ヘッダフィルタが答えたり拒んだりしないレスポンスのハンドラには、必要な変更はありません。nginxがヘッダフィルタでリクエストに答えたときと、ヘッダフィルタがレスポンスを拒んだときは、クライアントにその答えだけが届きます。そのステータスのページは、`error_page`で返せます。v2.8.3も同じです。
- [ハンドラで効果の無いメソッドは、そのハンドラで`RuntimeError`を出す](../../releases/v3.0.0.ja.md#ハンドラで効果の無いメソッドはそのハンドラでruntimeerrorを出す826)：`mruby_log_handler*`、`mruby_output_header_filter*`、`mruby_output_body_filter*`、`mruby_set`、`mruby_set_code`のコードで、下の一覧の「新しく例外を出す場所」にあたるメソッドを探してください。v2系では、これらの呼び出しは、ほとんどの場合レスポンスに影響せずに戻りました。v3.0.0では、メソッドとハンドラを名前で示す`RuntimeError`を出します。出力フィルタでは、フィルタのほかの例外と同じく、クライアントにレスポンスの代わりに500が届きます。`mruby_set`では、上の`sub_request`と同じく、リクエストは500になります。呼び出しを消すか、「動く場所」のハンドラへ移してください。フェーズのハンドラは、post_read、server rewrite、rewrite、access、contentのハンドラを指します。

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
- [`mruby_set`のハンドラと出力フィルタでは、ローカルのURIへの`Nginx.redirect`が`RuntimeError`を出す](../../releases/v3.0.0.ja.md#mruby_setのハンドラと出力フィルタではローカルのuriへのnginxredirectがruntimeerrorを出す833)：`mruby_set`、`mruby_set_code`、`mruby_output_header_filter*`、`mruby_output_body_filter*`のコードで、パスを渡した`Nginx.redirect`を探してください。v2系では呼び出しの中でリダイレクト先のロケーションのハンドラが動きましたが、v3.0.0では呼び出しが`RuntimeError`を出し、内部リダイレクトをしません。リクエストは500になります。`mruby_set`では、上の`sub_request`と同じく、その後にコードが例外で終わったときで、フィルタでは、コードがこの例外を捕まえないときです。呼び出しは、rewriteかaccessのハンドラへ移してください。そこでは、ハンドラが終わったときにリダイレクトが効きます。

  ```ruby
  # in mruby_set_code: v2: the redirect runs inside the call   v3.0.0: RuntimeError, and the request gets 500
  Nginx.redirect "/denied" unless Nginx::Var.new.http_x_key
  # in mruby_access_handler_code: the redirect takes effect when the handler ends, on v3.0.0
  Nginx.redirect "/denied" unless Nginx::Var.new.http_x_key
  ```

- [nginxが知らない変数と、スクリプトからの変更を許さない変数への代入が例外を出す](../../releases/v3.0.0.ja.md#nginxが知らない変数とスクリプトからの変更を許さない変数への代入が例外を出す854)：`Nginx::Var`による代入(`v.<name> =`と`set`)を探してください。v2系のサーバーの`error.log`にある、`ngx_mrb_var_set_vector`と`ngx_mrb_var_set_func`の`is not found`、`not changeable`、`is not assinged`という`error`の行も探してください。これらの行には、代入が届かなかった変数の名前が書いてあります。v2系では、このような代入は行をログに書いて`nil`を返し、処理を続けました。v3.0.0では、nginxが知らない名前への代入は`NameError`を出し、スクリプトからの変更をnginxが許さない変数と、nginxが値を持たない変数への代入は`RuntimeError`を出します。`mruby_set`では、その後にコードが例外で終わると、リクエストは500になります。変数を`set`か`mruby_variable`で宣言するか、`Nginx::Request`と`Nginx::Headers_in`のセッターでリクエストを変えてください。

  ```ruby
  v = Nginx::Var.new
  v.backend_url = "http://10.0.0.2/"   # no set or mruby_variable declares $backend_url: v2: nil and an error line   v3.0.0: NameError
  v.uri = "/other"                      # v2: nil and an error line   v3.0.0: RuntimeError
  Nginx::Request.new.uri = "/other"     # changes the URI on both
  ```

- [`Nginx::Headers_in#delete`と`Nginx::Headers_out#delete`が、その名前のヘッダをすべて取り除く](../../releases/v3.0.0.ja.md#nginxheaders_indeleteとnginxheaders_outdeleteがその名前のヘッダをすべて取り除く855)、[`Nginx::Headers_out`で設定した`Content-Type`、`Location`、`Date`、`Server`を、nginxが自分のヘッダとして扱う](../../releases/v3.0.0.ja.md#nginxheaders_outで設定したcontent-typelocationdateserverをnginxが自分のヘッダとして扱う855)、[ヘッダの名前にシンボルを使え、文字列でない値を`to_s`で変換する](../../releases/v3.0.0.ja.md#ヘッダの名前にシンボルを使え文字列でない値をto_sで変換する855)、[`Nginx::Headers_in#[]=`で足したリクエストヘッダを、`proxy_pass`が見分ける](../../releases/v3.0.0.ja.md#nginxheaders_inで足したリクエストヘッダをproxy_passが見分ける855)：`headers_in`と`headers_out`の`delete`、大文字と小文字を問わず`Content-Type`、`Location`、`Date`、`Server`を扱う呼び出し、同じlocationに`proxy_pass`か`grpc_pass`がある`[]=`を探してください。v3.0.0では、`delete`はv2系のように最初の1つではなく、その名前のヘッダをすべて取り除きます。レスポンスの4つのヘッダはnginx自身のヘッダになるので、レスポンスはそれぞれを1行だけ持ち、`[]`はnginxが持つ`Content-Type`を読みます。`charset=`の引数を持つ`Content-Type`は、引数の前の種類で`gzip_types`などに一致します。`/`で始まる`Location`は、`run`で動かすRackのアプリケーションが返すものも含めて、`absolute_redirect`がonのときに絶対URLになり、`Server`や`Date`を削除するとnginx自身の値に戻ります。`proxy_pass`は、`proxy_set_header`かproxyモジュールが設定するヘッダについて、スクリプトが足した行ではなく自分の値を送ります。文字列でない値は、v2系では`TypeError`を出しましたが、v3.0.0では`to_s`で変換します。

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

- [`alias`と`proxy_pass`は、`Nginx::Request#uri=`がlocationの外へ変えたURIを削らない](../../releases/v3.0.0.ja.md#aliasとproxy_passはnginxrequesturiがlocationの外へ変えたuriを削らない)、[`Nginx::Request#uri=`に渡した空の値は、パス`/`になる](../../releases/v3.0.0.ja.md#nginxrequesturiに渡した空の値はパスになる)、[ファイルの型は、`Nginx::Request#uri=`の後の拡張子で決まる](../../releases/v3.0.0.ja.md#ファイルの型はnginxrequesturiの後の拡張子で決まる)：`alias`か、URIを書いた`proxy_pass`のあるlocationで、パスからlocationの名前を取り除く`uri=`を探してください。upstreamには、スクリプトが書いたパスが、`proxy_pass`のURIを付けずに届きます。`alias`は500で応答するので、このようにファイルを返すlocationでは`root`を使ってください。空のパスは`/`になり、ファイルの型は新しいパスの拡張子で決まります。v2.8.3も同じです。

  ```nginx
  location /api/ {
      # a request for /api/users/1; v2.8.2: the upstream gets /v1/s/1   v3.0.0: /users/1
      mruby_rewrite_handler_code 'r = Nginx::Request.new; r.uri = r.uri.sub("/api", ""); Nginx.return Nginx::DECLINED';
      proxy_pass http://backend/v1/;   # without the handler, the upstream gets /v1/users/1 on both
  }
  ```
- [URIを書かない`proxy_pass`と`grpc_pass`が、`Nginx::Request#uri=`の設定したパスを送る](../../releases/v3.0.0.ja.md#uriを書かないproxy_passとgrpc_passがnginxrequesturiの設定したパスを送る)、[`Nginx::Request#uri=`のパスを、エンコードしてupstreamへ送る](../../releases/v3.0.0.ja.md#nginxrequesturiのパスをエンコードしてupstreamへ送る)：`proxy_pass http://backend;`のようにupstreamの名前の後に何も書かない`proxy_pass`か、`grpc_pass`へ進むリクエストのハンドラで、`uri=`を探してください。`try_files`か`error_page`と、名前つきのlocationを通るリクエストも含みます。v2系では、upstreamにクライアントのリクエストターゲットが届きます。v3.0.0では、新しいパスに、リクエストのクエリが付いて届きます。ファイルの名前のように、nginxの中だけのためにパスを変えるところでは、`proxy_pass http://backend$request_uri;`と書いてください。`$request_uri`は、どちらの系列でもクライアントのリクエストターゲットです。`proxy_cache_key`が`$request_uri`を使い、新しいパスがそれ以外の値でも変わるときは、キーに`$uri`を足してください。`uri=`には、どの`proxy_pass`でも、クエリを付けずにデコードしたパスを渡してください。v3.0.0では、nginxがエンコードします。

  ```nginx
  location /app/ {
      # a request for /app/a%2Fb?q=1; v2: the upstream gets /app/a%2Fb?q=1   v3.0.0: /new/a/b?q=1
      mruby_rewrite_handler_code 'r = Nginx::Request.new; r.uri = r.uri.sub("/app/", "/new/"); Nginx.return Nginx::DECLINED';
      proxy_pass http://backend;   # with "http://backend$request_uri;", /app/a%2Fb?q=1 on both
  }
  ```

  ```ruby
  # with proxy_pass http://backend/; and a request for /old
  r.uri = "/new/a%20b?q=2"     # v2: the upstream gets /new/a%20b?q=2   v3.0.0: /new/a%2520b%3Fq=2
  r.uri = "/new/a b"           # v3.0.0: with the line below, /new/a%20b?q=2
  r.args = "q=2"
  ```
- [nginxがURIをファイルに対応させないと、`mruby_add_handler`が500を返す](../../releases/v3.0.0.ja.md#nginxがuriをファイルに対応させないとmruby_add_handlerが500を返す)：`alias`のあるlocationで、`mruby_add_handler on`を探してください。`rewrite ... break`がURIを変えるか、スクリプトが`Nginx::Request#uri=`でURIをlocationの外へ変えるところでは、`alias`でなく`root`を書いてください。v2.8.3も同じです。

  ```nginx
  location /scripts/ {
      # a request for /scripts/old/x.rb; with "alias /srv/scripts/;", v2.8.2: no response   v3.0.0: 500
      root /srv;                                          # runs /srv/scripts/new/x.rb on both
      rewrite ^/scripts/old/(.*)$ /scripts/new/$1 break;
      mruby_add_handler on;
  }
  ```
- [リクエストのときに読めないかコンパイルできないスクリプトのファイルは、そのリクエストだけを500にする](../../releases/v3.0.0.ja.md#リクエストのときに読めないかコンパイルできないスクリプトのファイルはそのリクエストだけを500にする)：必要な変更はありません。v2系では、nginxがこのようなリクエストの接続を応答せずに閉じます。v3.0.0では、クライアントに500か、500の`error_page`が返り、アクセスログのステータスは500になります。`error.log`の監視は、そのスクリプトのファイルを使うリクエストの、`failed to recompile`の行の次に、ファイルの例外を見つけます。
- [URIを書かない`proxy_pass`が、`Nginx::Request#args=`と`#uri_args=`の設定した引数を送る](../../releases/v3.0.0.ja.md#uriを書かないproxy_passがnginxrequestargsとuri_argsの設定した引数を送る)：`proxy_pass http://backend;`のようにupstreamの名前の後に何も書かない`proxy_pass`か、`grpc_pass`のあるlocationで、`args=`と`uri_args=`を探してください。v2系では、upstreamにクライアントのクエリが届きます。v3.0.0では、nginxが正規化したパスの後に、新しいクエリが付いて届きます。`proxy_cache_key`を書いていない`proxy_cache`は、同じリクエストターゲットをキーに使います。スクリプトが消す引数だけが違うリクエストは、保存した1つのレスポンスを共有します。その引数でレスポンスが変わるときは、`proxy_cache_key`を書いてください。1バイトずつ決めたリクエストターゲットが要るときは、`args=`の後に`unparsed_uri=`で設定してください。

  ```ruby
  # with proxy_pass http://backend; and a request for /a%2Fb?old=1
  r = Nginx::Request.new
  r.args = "new=1"   # v2: the upstream gets /a%2Fb?old=1   v3.0.0: /a/b?new=1
  ```
- [`Nginx::Request#content_type=`は、nginxのフィルタにも効く](../../releases/v3.0.0.ja.md#nginxrequestcontent_typeはnginxのフィルタにも効く)：`gzip on`、`charset`、`ssi on`、`sub_filter`のあるところで、`content_type=`を探してください。`http`と`server`のレベルに書いたものも含みます。v2系では、これらのフィルタはハンドラの出力をそのままにします。v2.8.3が変えるのは、出力フィルタだけです。v3.0.0では、ハンドラの出力にも効きます。SSIの命令を書かずに`text/html`を返すハンドラのlocationには、`ssi off;`を書いてください。

  ```nginx
  location /hello {
      # v2: the body is sent as it is   v3.0.0 with "ssi on;" in the server: nginx runs SSI commands in it
      ssi off;
      mruby_content_handler_code '
        Nginx::Request.new.content_type = "text/html"
        Nginx.rputs "<p>hello</p>"
      ';
  }
  ```

- [nginxが、`Nginx::Headers_in#delete`と`#[]=`の後のリクエストヘッダを読む](../../releases/v3.0.0.ja.md#nginxがnginxheaders_indeleteとの後のリクエストヘッダを読む)：nginxが自分でも使うヘッダと、設定が`$http_NAME`で読むヘッダに対する、`headers_in`の`delete`と`[]=`を探してください。nginxが使うヘッダは、`Accept-Encoding`、`Range`、`If-`で始まるヘッダ、`Authorization`、`Cookie`、`User-Agent`、`X-Forwarded-For`、`Expect`、`Upgrade`などです。v3.0.0では、nginxは、スクリプトが変えた後のヘッダで処理を続けます。クライアントが送っていないヘッダも同じです。`Content-Length`と`Transfer-Encoding`だけは、[`[]=`で値を渡しても変わりません](../../releases/v3.0.0.ja.md#nginxheaders_inがcontent-lengthとtransfer-encodingを変えない)。名前の書き方が違っても同じです。この2つは、nginxが、自分の送るボディに合わせて書きます。v2.8.3も同じです。v2.8.2までは、スクリプトの行がnginxの行と並んでupstreamに届いていました。upstreamが受け取る値だけを変えるには、リクエストヘッダはそのままにして、upstreamへのヘッダを設定してください。

  ```nginx
  # v2.8.2: nginx still compresses the response for the client   v3.0.0: it does not
  mruby_access_handler_code 'Nginx::Request.new.headers_in.delete "Accept-Encoding"';

  # on both, only the upstream gets no Accept-Encoding
  proxy_set_header Accept-Encoding "";
  ```

  クライアントが送ったヘッダについては、v2.8.3も同じです。v2.8.3では、スクリプトが足したヘッダを、nginx自身は使いません。
- [`Nginx::Headers_out#delete`の後のヘッダを、その名前と値で送る](../../releases/v3.0.0.ja.md#nginxheaders_outdeleteの後のヘッダをその名前と値で送る)：必要な変更はありません。`delete`の後に足したヘッダは、消したヘッダがレスポンスの最後のヘッダだったときも、渡した名前と値を持ちます。v2.8.3も同じです。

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

- [`Nginx::Headers_out#[]=`が、`Transfer-Encoding`を送らない](../../releases/v3.0.0.ja.md#nginxheaders_outがtransfer-encodingを送らない)：必要な変更はありません。v2.8.3も同じです。

- [先に`$request_body`が読まれていても、後のハンドラとアクセスログがリクエストのボディを受け取る](../../releases/v3.0.0.ja.md#先にrequest_bodyが読まれていても後のハンドラとアクセスログがリクエストのボディを受け取る)：設定の`log_format`、`map`、`proxy_set_header`などで`$request_body`と`$request_body_file`を探し、そこでボディを読むハンドラを確かめてください。v2系より多くのリクエストで、ボディを受け取ります。ボディの全体を見る必要のあるスクリプトは、v2系と同じく、`nil`を拒否してください。`$request_body`を書くアクセスログには、これまで無かったボディが残ります。v2.8.3も同じです。

  ```ruby
  body = Nginx::Request.new.body                      # v2: can be nil although nginx has the body   v3.0.0: the body
  Nginx.return Nginx::HTTP_BAD_REQUEST if body.nil?   # no body, or one that is larger than client_body_buffer_size, on both
  ```
- [`mruby_post_read_handler`が、nginxのrealipの後に動く](../../releases/v3.0.0.ja.md#mruby_post_read_handlerがnginxのrealipの後に動く)、[先に読まれた`$remote_addr`も、クライアントのアドレスになる](../../releases/v3.0.0.ja.md#先に読まれたremote_addrもクライアントのアドレスになる)：`set_real_ip_from`を探し、そこに`mruby_post_read_handler*`と、`remote_ip`、`$remote_addr`、`$binary_remote_addr`をロードバランサのアドレスと比べるハンドラがあるかを確かめてください。ロードバランサのアドレスは`$realip_remote_addr`にあります。モジュールに読ませるために`real_ip_header`のヘッダをpost_readハンドラで書くことは、できなくなります。ロードバランサが送るヘッダの名前を書いてください。`location`に書いた`set_real_ip_from`では、rewriteハンドラは今もモジュールより前に動きますが、そこで読んだ値は、後のハンドラとアクセスログに残りません。v2.8.3で変わるのは、この最後の点だけです。

  ```nginx
  server {
      set_real_ip_from 192.0.2.10;    # the load balancer
      real_ip_header X-Forwarded-For;
      mruby_post_read_handler_code '
          Nginx::Connection.new.remote_ip      # v2: 192.0.2.10   v3.0.0: the address of the client
          Nginx::Var.new.realip_remote_addr    # 192.0.2.10 on both
          Nginx.return Nginx::DECLINED
      ';
  }
  ```
- [`Nginx::Headers_in#all`、`Nginx::Headers_out#all`、`Nginx::Async::HTTP::Response#headers`が、同じ名前のヘッダの値をすべて持つ](../../releases/v3.0.0.ja.md#nginxheaders_inallnginxheaders_outallnginxasynchttpresponseheadersが同じ名前のヘッダの値をすべて持つ)：`headers_in`、`headers_out`、`Nginx::Headers_in`、`Nginx::Headers_out`に対する`.all`と、`Nginx::Async::HTTP.sub_request`の返すレスポンスと`Nginx::Async::HTTP.last_response`に対する`.headers`を探してください。値はArrayのことがあり、大文字と小文字だけが違う名前は1つのエントリーになります。

  ```ruby
  # X-Role: a, X-Role: b, x-role: c
  hin = Nginx::Request.new.headers_in
  hin.all        # v2: {"X-Role" => "b", "x-role" => "c"}   v3.0.0: {"X-Role" => ["a", "b", "c"]}
  hin["X-Role"]  # ["a", "b", "c"] on both
  hin.all.each { |name, value| [value].flatten.each { |v| Nginx.echo "#{name}: #{v}" } }   # runs on both
  ```
- [Rackの`rack.input`が、どのメソッドでもリクエストのボディを持つ](../../releases/v3.0.0.ja.md#rackのrackinputがどのメソッドでもリクエストのボディを持つ)：`run`が呼ぶアプリケーションで、`rack.input`と`HTTP_`を探してください。locationには、`mruby_enable_read_request_body on`と、アプリケーションが受け付けるボディの大きさの`client_body_buffer_size`が要ります。無いと、`rack.input`を読んだときに例外になります。同じ名前の複数のヘッダは、上の`Nginx::Headers_in#all`の変更で、1つの値につながります。v2.8.3も同じです。`underscores_in_headers on`で、リクエストに`X-Name`と`X_Name`の両方があるときだけ、値の順が違います。例は[エントリー](../../releases/v3.0.0.ja.md#nginxheaders_inallnginxheaders_outallnginxasynchttpresponseheadersが同じ名前のヘッダの値をすべて持つ)にあります。

  ```ruby
  env["rack.input"].read        # a PATCH with a body; v2: ""   v3.0.0: the body
  env["HTTP_X_FORWARDED_FOR"]   # two such headers, a and b; v2: "b"   v3.0.0: "a, b"
  ```
- [ステップの多すぎる正規表現の検索が`RegexpError`を出す](../../releases/v3.0.0.ja.md#ステップの多すぎる正規表現の検索がregexperrorを出す)、[`Regexp#match?`、`String#match?`、`String#=~`が、検索のエラーを例外として出す](../../releases/v3.0.0.ja.md#regexpmatchstringmatchstringが検索のエラーを例外として出す)：リクエストボディなどの長い値に使う正規表現のうち、繰り返しの中に繰り返しのあるもの(`(a+)+`)と、繰り返しの後に失敗しうるものが続くもの(`\s+$`)を探してください。ステップの少ない書き方に変えるか、500以外で応答するところでは例外を`rescue`するか、初期化のコードで別の上限を設定してください(`mruby_init_code 'Regexp.step_limit = 1_000_000_000';`)。v2.8.3も同じです。

  ```ruby
  begin
    body =~ /\s+$/       # v2: takes as long as it needs   v3.0.0: RegexpError after 100,000,000 steps
  rescue RegexpError
    Nginx.return Nginx::HTTP_BAD_REQUEST
  end
  body =~ /\S\s+\z/     # few steps on both
  ```
- [正規表現が文字の途中で終わる文字列を扱い、`String#split`がNULを含む文字列を扱う](../../releases/v3.0.0.ja.md#正規表現が文字の途中で終わる文字列を扱いstringsplitがnulを含む文字列を扱う)：`sub`、`gsub`、`split`の`ArgumentError`を`rescue`するコードと、分けた結果に`nil`があるかを調べるコードを探してください。UTF-8として正しくない値を拒否する必要があるハンドラは、先に調べてください。v2.8.3も同じです。

  ```ruby
  "aaa\xF0".sub(/[^a]+/, "x")    # v2: ArgumentError   v3.0.0: "aaax"
  "ab\xF0".split(/[^a-b]+/, 2)   # v2: ["ab", nil]     v3.0.0: ["ab", ""]
  "a\0b,c".split(/,/)            # v2: ArgumentError   v3.0.0: ["a\0b", "c"]
  ```
- [`JSON.generate`と`to_json`が、63ビットを超える整数を数で書く](../../releases/v3.0.0.ja.md#jsongenerateとto_jsonが63ビットを超える整数を数で書く)：`JSON.generate`、`JSON.dump`、`to_json`のうち、この大きさになりうるIDやカウンタ、クライアントの数字を書くものを探してください。受け取る側が文字列を求めるときと、全部の桁を渡す必要があるときは、`to_s`を書いてください。v2.8.4も同じです。

  ```ruby
  JSON.generate({ "id" => 2**64 })        # up to v2.8.3: {"id":"18446744073709551616"}   v3.0.0: {"id":18446744073709551616}
  JSON.generate({ "id" => (2**64).to_s }) # {"id":"18446744073709551616"} on both
  ```
- [`String#match`と`#match?`が、文字列を正規表現として受け取る](../../releases/v3.0.0.ja.md#stringmatchとmatchが文字列を正規表現として受け取る)：クライアントの値を引数にした`.match(`と`.match?(`を探して、値をエスケープしてください。v2.8.4も同じです。

  ```ruby
  "order-42".match?('\d+')            # up to v2.8.3: TypeError   v3.0.0: true
  path.match?(Regexp.escape(value))   # the text of the value, on v3.0.0
  path.include?(value)                # the same on both
  ```
- [長い文字列から切り出した正規表現でも、`Regexp#to_s`が正規表現の全体を返す](../../releases/v3.0.0.ja.md#長い文字列から切り出した正規表現でもregexpto_sが全体を返す)、[正規表現を別の正規表現に埋め込んでも、`\/`と、オプション`x`の空白の意味が変わらない](../../releases/v3.0.0.ja.md#別の正規表現に入れてもとオプションxの空白の意味は同じ)：正規表現の中の`#{}`と、正規表現の`to_s`を探してください。正規表現の一部をほかの文字列から切り出しているか、`\/`が入っているときは、その正規表現で扱う文字列を確かめてください。何にでもマッチしていた部分や、一度もマッチしなかった部分が、書いたとおりにマッチするようになります。v2.8.4も同じです。

  ```ruby
  admin = %r{\/admin}
  "/admin" =~ %r{\A#{admin}}     # up to v2.8.3: nil   v3.0.0: 0
  ```
- [`MatchData#[]`、`#begin`、`#end`、`#offset`と`Regexp.new`が、グループの名前とオプションの文字列を最後まで使う](../../releases/v3.0.0.ja.md#matchdatabeginendoffsetとregexpnewがグループの名前とオプションを最後まで読む)：途中にNULのあるグループの名前を渡すスクリプトでなければ、変えるものはありません。このような名前は`IndexError`になります。v2.8.4も同じです。
- [mruby-encodingか`MRB_UTF8_STRING`を使うビルドで、マッチから得た文字列が、元の文字列全体のメモリを残す](../../releases/v3.0.0.ja.md#mruby-encodingかmrb_utf8_stringを使うビルドでマッチから得た文字列が元の文字列全体のメモリを残す)：このビルドでは、`$1`など、マッチから得た文字列をリクエストの後も残すスクリプトを探し、コピーの`$1 + ''`を残してください。デフォルトのビルドには影響しません。v2.8.4も同じです。
- [`Nginx::Request#uri_args`と`#post_args`で、`=`の無い引数の値が`""`になる](../../releases/v3.0.0.ja.md#nginxrequesturi_argsとpost_argsでの無い引数の値がになる)：上の検索で、`uri_args`と`post_args`が見つかります。`=`の無い引数があるかどうかは、`key?`で調べるか、値を`""`と比べてください。v2.8.3も同じです。

  ```ruby
  # a request for /x?a&b=1&c
  args = Nginx::Request.new.uri_args   # v2: {"a" => "b", "1" => "c"}   v3.0.0: {"a" => "", "b" => "1", "c" => ""}
  args.key?("a")                       # whether the argument is there, on v3.0.0
  ```
- [`mrbgems/mruby-http`の`HTTP::Parser`は、文字列の最初のメッセージを読む](../../releases/v3.0.0.ja.md#mrbgemsmruby-httpのhttpparserは文字列の最初のメッセージを読む)：`mrbgems/mruby-http`を入れたビルドのスクリプトで、`HTTP::Parser`を探してください。デフォルトのビルドには、このgemは入っていません。最初のメッセージの後のデータは、新しいパーサーに渡してください。このようなデータを拒否する必要があるときは、長さを比べてください。v2.8.3も同じです。

  ```ruby
  # two requests, for /a and for /b, in one String
  HTTP::Parser.new.parse_request(two).path   # v2: "/b"   v3.0.0: "/a"
  ```
- [`Kernel#rand`の数が、ワーカーごとに違うものになる](../../releases/v3.0.0.ja.md#kernelrandの数がワーカーごとに違うものになる)：必要な変更はありません。すべてのワーカーで同じ数が要るときだけ、`mruby_init_code`で`srand(n)`を呼んでください。v2.8.3も同じです。
- [上限が`2**32`以上の`rand(n)`が、範囲全体から、前とは別の数を返す](../../releases/v3.0.0.ja.md#上限が232以上のrandnが範囲全体から前とは別の数を返す)：ほとんどのスクリプトには、必要な変更はありません。種を決めて、`2**32`以上の上限を使うときは、前とは別の数が出ます。トークンのように、他人に当てられてはいけない値には、`SecureRandom.hex(16)`を使ってください。
- [`Redis#sadd`、`#srem`、`#pfadd`、`#pfcount`、`#pfmerge`、`#watch`は、Stringでない値に`TypeError`を出す](../../releases/v3.0.0.ja.md#redissaddsrempfaddpfcountpfmergewatchはstringでない値にtypeerrorを出す)と、[`Redis.new`と`Redis.connect_set_udptr`は、Stringでないホストと数でないポートに`TypeError`を出す](../../releases/v3.0.0.ja.md#redisnewとredisconnect_set_udptrはstringでないホストと数でないポートにtypeerrorを出す)：`grep -rnE '\.(sadd|srem|pfadd|pfcount|pfmerge|watch)|Redis\.(new|connect_set_udptr)' /path/to/your/scripts`で呼び出しを探してください。ヘッダ、引数、`ENV`から取るキー、ホスト、ポートは、無いことがあります。そのときにどうするかを呼び出しの前に決めるか、`TypeError`をrescueしてください。nginxは、`nginx.conf`に`env REDIS_HOST;`が無いと、ワーカーの環境変数を消します。v2系のビルドはgemをcloneするので、同じ変更が入ります。

  ```ruby
  # v2: no exception for a host that is nil   v3.0.0: TypeError
  redis = Redis.new(ENV["REDIS_HOST"] || "127.0.0.1", 6379)

  role = Nginx::Headers_in.new["X-Role"]   # nil without the header, an Array for several of them
  redis.sadd "roles", role if role.is_a?(String)
  ```
- [`Redis#set`が、オプションのHashをそのまま残す](../../releases/v3.0.0.ja.md#redissetがオプションのhashをそのまま残す)：定数などに置いて、複数の`Redis#set`で使うオプションのHashを探してください。どのキーにも期限が付き、`"NX"`がどのキーも守るようになります。v2系が期限なしで書いたキーには、`Redis#expire`で期限を付けるか、消してください。

`Dir.children`、`Dir#each_child`、`Dir.empty?`と、`Dir`に対する`Enumerable`のメソッドは、v2.7系のスクリプトには新しいものです。v2.8.3にはあります。最初の2つは`.`と`..`を含みません。詳しくは[新機能](../../releases/v3.0.0.ja.md#新機能)にあります。

## ログの<wbr>監視

- [`Exception#inspect`の形式が変わり、`error.log`の`mrb_run failed`の行も変わる](../../releases/v3.0.0.ja.md#exceptioninspectの形式が変わりerrorlogのmrb_run-failedの行も変わる561)：ログのパーサとアラートのルールで、`mrb_run failed`の行に対するパターンと、行の最後にある括弧の中の例外のクラスを探してください。

  ```
  v2:     mrb_run failed: return 500 HTTP status code to client: error: boom (RuntimeError)
  v3.0.0: mrb_run failed: return 500 HTTP status code to client: error: #<RuntimeError: boom>
  ```

  `\(RuntimeError\)$`のようなパターンは、`#<RuntimeError: `に書き換えます。
- [`--with-debug`のビルドでは、例外を出したstreamのセッションとフックも、例外のbacktraceを書く](../../releases/v3.0.0.ja.md#--with-debugのビルドでは例外を出したstreamのセッションとフックも例外のbacktraceを書く796)：ほとんどのビルドでは、変えるものはありません。`--with-debug`でビルドしたnginxでは、次のコードで発生した例外の後にも、HTTPと同じようにbacktraceが続くようになります。対象は、`mruby_stream`、`mruby_stream_init`、`mruby_stream_init_worker`、`mruby_stream_exit_worker`とそれぞれの`_code`の形、`mruby_stream_server_context_code`です。backtraceは、フレームごとに1行ずつ`error`のレベルで書きます。行の例は`/path/to/handler.rb:10:in bar`です。セッションのコードでは、各行にセッションのクライアントとサーバーが付きます。`mrb_run failed`の行は、文言もレベルも変わりません。`build.sh`の既定のビルドのように`--with-debug`を付けないビルドは、backtraceを書きません。`error`のレベルの行で例外を数えるアラートやログの解析では、代わりに`mrb_run failed`の行を数えてください。
- [nginxが`server_name`でserverを選ぶために動かない`mruby_stream`のコードに、nginxが警告を出す](../../releases/v3.0.0.ja.md#nginxがserver_nameでserverを選ぶために動かないmruby_streamのコードにnginxが警告を出す)：`nginx -t`を実行し、`does not run for connections to`の行を探してください。コードをそのアドレスのデフォルトサーバーに移すか、その名前に別の`listen`のアドレスを用意してください。
- [`inspect`が例外を出すかString以外を返す例外は、クラス名で`error.log`に書く](../../releases/v3.0.0.ja.md#inspectが例外を出すかstring以外を返す例外はクラス名でerrorlogに書く799)：変えるものはありません。例外のクラスの`inspect`を定義し直し、例外を出すか、String以外を返すようにしたスクリプトでは、そのような例外ごとに、`error.log`に行が書かれるようになります。v2系は、この行を書いていませんでした。この行のレベルと、例外の前の文言は、ほかの`mrb_run failed`の行と同じです。レベルは`error`で、`mruby_stream_server_context_code`では`emerg`です。この行は、例外の`inspect`の代わりに、例外のクラスを示します。

  ```
  error: #<MyError> (inspect raised ArgumentError)
  error: #<MyError> (inspect did not return a String)
  ```

  そのような例外のメッセージを`error.log`で見るには、`inspect`がStringを返すようにしてください。
- [`NoMethodError`のメッセージがレシーバのクラスを示す](../../releases/v3.0.0.ja.md#nomethoderrorのメッセージがレシーバのクラスを示す561)：メッセージの後に` for <class>`が続くので、`undefined method 'foo'`で終わるパターンはもう一致しなくなりました。
- [nginxが設定を読む間のメッセージのレベルが`notice`から`info`になる](../../releases/v3.0.0.ja.md#nginxが設定を読む間のメッセージのレベルがnoticeからinfoになる565)：ログのパーサ、アラートのルール、起動のスクリプトで、`mechanism enabled`、`compile info`、`target variable`、`ngx_mruby NOTICE`を探してください。nginxは、起動しても、もうこれらの行を書きません。`nginx -t`は、これらを`[info]`で起動時のログに書きます。起動時のログは`-e`で指定したファイルで、指定しなければnginxに組み込んだエラーログのパスです。デフォルトでは、プレフィックスの下の`logs/error.log`です。nginxが起動時のログの行を端末にも出すのは`warn`以上だけなので、`nginx -t`の出力にはこれらの行が出ません。

  ```
  v2, start:                  [notice] ... ngx_mruby/<version> (mruby/<version>) mechanism enabled in ...
  v3.0.0, start:              no such line
  v3.0.0, nginx -t:           [info] ... ngx_mruby/<version> (mruby/4.1.1) mechanism enabled in ...   (startup log only)
  v3.0.0, nginx -t -e stderr: [info] ... ngx_mruby/<version> (mruby/4.1.1) mechanism enabled in ...   (terminal)
  ```

  モジュールが読み込まれたことをこれらの行で確かめるには、`nginx -t -e stderr`を実行してその出力を読むか、`nginx -t`の後に起動時のログを読んでください。

  ```sh
  nginx -t -e stderr 2>&1 | grep 'mechanism enabled'
  ```

- [`info`のレベルのエラーログには、値でなく値の長さを書く](../../releases/v3.0.0.ja.md#infoのレベルのエラーログには値でなく値の長さを書く)：`set variable key:`、`return value=(`、`hooked mruby inline`に対するパターンを探してください。これらの行には、値とコードの代わりに、その長さが入ります。v2.8.3も同じです。

  ```
  v2:     ... set variable key:token val:abc
  v3.0.0: ... set variable key:token len:3
  ```

- [`error.log`の一部の行で、Cの関数の名前が変わる](../../releases/v3.0.0.ja.md#errorlogの一部の行でcの関数の名前が変わる)：`ngx_http_mruby_content_handler`、`ngx_mrb_var_set_vector`、`ngx_mrb_var_set_func`のようなCの関数の名前と、その後の数に対するパターンを探してください。その後に続く文言に一致させてください。

  ```
  v2:     ... ngx_http_mruby_content_handler:2434 request_file(/srv/www/x.rb) not found
  v3.0.0: ... ngx_http_mruby_run_add_handler:2067 request_file(/srv/www/x.rb) not found
  ```
- [`Nginx.module_version`と`mechanism enabled`の行が3.0.0を示す](../../releases/v3.0.0.ja.md#nginxmodule_versionとmechanism-enabledの行が300を示す823)：スクリプトで`Nginx.module_version`を探し、ログのパーサとアラートのルールで、`ngx_mruby/`の後のバージョンに対するパターンを探してください。`2.7.1`のようなv2系のバージョンとの比較や、`ngx_mruby/2\.`のようなパターンは、もう一致しません。v3.0.0とそのプレリリースは`3.0.0`を示します。
- [構文エラーのメッセージがPrismのものになる](../../releases/v3.0.0.ja.md#構文エラーのメッセージがprismのものになる678)：`unexpected end of file`のような、`syntax error`の後の文面に対するパターンは、もう一致しません。`SyntaxError`と、ファイルの名前と行に一致させてください。

  ```
  v2.7:              file (eval) line 1: syntax error, unexpected end of file
  v2.8.3 and v3.0.0: file (eval) line 1: syntax error, unexpected end-of-input; expected an expression after the operator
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
grep -rnE 'Data_Wrap_Struct|mrb_data_object_alloc|MRB_SET_INSTANCE_TT|MRB_ARGS_|mruby/ext/io\.h|mrb_alloca|mrb_open|allocf|MRB_NO_PRESYM|FROZEN' src/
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

  if ((o)->frozen) { /* ... */ }           /* was: if (MRB_FROZEN_P(o)) */
  (o)->frozen = 1;                         /* was MRB_SET_FROZEN_FLAG(o); with 0, MRB_UNSET_FROZEN_FLAG(o) */
  ```

- [C拡張：`mruby.h`をインクルードするソースに、生成されたヘッダが必要になる](../../releases/v3.0.0.ja.md#c拡張mrubyhをインクルードするソースに生成されたヘッダが必要になる561)：そのようなソースをmrubyのビルドの外でコンパイルするところでは、`-I<mruby>/include`の隣に`-I<mruby>/build/host/include`を加えてください。

## 結果を<wbr>確かめる

1. すべてのスクリプトを、mruby 4.1.1の`mrbc`でコンパイルします。このリリースを`sh build.sh`か`sh test.sh`でビルドした後なら、`mruby/bin/mrbc -c`でスクリプトの構文を確かめられます。`mrbc -c`は`Syntax OK`を出力するか、エラーの行を出力して終了ステータス1で終わります。メソッドの本体で定数に代入したときのエラーの行は、`<file>:2:3: syntax error, dynamic constant assignment`です。

   ```sh
   for f in /path/to/scripts/*.rb; do mruby/bin/mrbc -c "$f" || echo "check: $f"; done
   ```

2. スクリプトのうち`Nginx`のクラスを呼ばない部分を、両方のバージョンで実行し、出力を比べます。`sh build.sh`は、そのビルドのgemを持つ`mruby`コマンドを`mruby/bin/`に作ります。それぞれのバージョンを、別々のチェックアウトでビルドしてください。

   ```sh
   for v in /path/to/ngx_mruby-v2 /path/to/ngx_mruby-v3; do
     "$v/mruby/bin/mruby" script.rb > "$(basename "$v").txt" 2>&1
   done
   diff ngx_mruby-v2.txt ngx_mruby-v3.txt
   ```

   v2.8系とv3.0.0の`mruby/`ディレクトリは、ほとんど同じです。違いの多くは、2つのビルドのgemと設定から来ます。そのため、`mruby/`だけをビルドしても、違いは見えません。
3. テスト用のサーバに、このリリースのモジュールと設定を入れて動かし、各ハンドラに届くリクエストを送ります。そして、`error.log`で、`NoMethodError`、`TypeError`、`ArgumentError`、`SyntaxError`を含む`mrb_run failed`の行を探します。

次のものは同じ方法で確かめて変わっていなかったので、確かめる必要はありません。`String#size`と`#length`はバイトを数えます。mruby-encodingのgemはデフォルトのビルドに入っていません。詳しくは[コアのgem](../install/README.md#コアのgem)にあります。ほかに、引数の数が違うときの`ArgumentError`、`Exception#message`、`Struct#inspect`、Integerの除算と剰余、0以上の数を渡す`Kernel#sleep`、`#usleep`も変わっていません。
