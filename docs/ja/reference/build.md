# ビルド

このページでは、ngx_mrubyのビルドの組み立て、`./configure`と`build.sh`のオプション、デフォルトのビルドに入るmrbgems、CIがビルドしてテストするバージョンを説明します。手順は[インストール](../install/README.md)にあります。

## ビルドの<wbr>組み立て

```diagram
build-layout
caption: ビルドのステップを、`./configure`と`make`が実行する順に示します。
source: configure.in 53-62 190-194
source: Makefile.in 27-28 87 98-119
source: config.in 48-81
source: build_config.rb 81-153
source: build.sh 103 107
at: c35606b0e 2026-10-19
configure: `./configure`が<wbr>`config.in`と<wbr>`Makefile.in`から<wbr>`config`と<wbr>`Makefile`を<wbr>書く
rake: `make`が<wbr>`build_config.rb`と<wbr>そのロックで<wbr>mrubyの<wbr>`rake`を<wbr>実行し、<wbr>mrbgemsを<wbr>含む<wbr>`libmruby.a`を<wbr>作る
mrbgems-config: `make`が、<wbr>そのmrubyの<wbr>ビルドの<wbr>フラグから<wbr>`mrbgems_config`を<wbr>書く。<wbr>動的な<wbr>ビルドでは<wbr>`mrbgems_config_dynamic`
nginx-configure: nginxの<wbr>`configure`を、<wbr>`--add-module`の<wbr>ngx_mrubyと<wbr>`ngx_devel_kit`で<wbr>実行する。<wbr>動的な<wbr>ビルドでは<wbr>`--enable-dynamic-module`に<wbr>従って<wbr>`--add-dynamic-module`を<wbr>使う。<wbr>`config`は<wbr>`mrbgems_config`を<wbr>読む
nginx-make: nginxの<wbr>`make`が、<wbr>ngx_mrubyを<wbr>組み込んだ<wbr>nginxか、<wbr>nginxが<wbr>読み込む<wbr>モジュールの<wbr>ファイルを<wbr>作る
modules: その中に<wbr>あるもの：<wbr>`ngx_http_mruby_module`、<wbr>nginxの<wbr>streamモジュールが<wbr>あるときの<wbr>`ngx_stream_mruby_module`、<wbr>ngx_mrubyの<wbr>upstreamの<wbr>keepaliveを<wbr>扱うモジュール
```

- `./configure`は、`config.in`と`Makefile.in`から`config`と`Makefile`を書きます。`--enable-dynamic-module`を付けると、`Makefile`はngx_mrubyを、`--add-module`ではなく`--add-dynamic-module`でnginxの`configure`に渡します。`dependence/ngx_devel_kit`は、いつも`--add-module`で渡します。`mruby_set`は、その`set_var`の部分を使います。
- `make`は、最初にmrubyをビルドします。`mruby/`の中で、`rake`は`build_config.rb`と`build_config.rb.lock`を読みます。`build_config.rb`にはコアのgemとサードパーティのmrbgemsが書いてあり、`build_config.rb.lock`はサードパーティの各mrbgemのコミットを固定します。結果は、gemを含むライブラリの`libmruby.a`と、gemが要るコンパイラとリンカのフラグを書いた`libmruby.flags.mak`です。`make`は、このファイルを元に`mrbgems_config`を書きます。動的なビルドでは`mrbgems_config_dynamic`を書きます。
- 次に`make`は、nginxのソースツリーでnginxの`configure`と`make`を実行します。`config`は`mrbgems_config`を読み、`libmruby.a`をnginxにリンクします。動的なビルドでは、モジュールのファイルにリンクします。モジュールには、`ngx_http_mruby_module`と、ngx_mrubyがupstreamとの接続を保つためのモジュールが入ります。そのモジュールのディレクティブが`mruby_upstream_keepalive`です。nginxのstreamモジュールを含むビルドでは、`ngx_stream_mruby_module`も入ります。
- `build.sh`は、自分でダウンロードしたnginxのソースで`./configure`を実行し、続いて、`make`を実行します。

## configureの<wbr>オプション

| オプション | 設定するもの | デフォルト |
|---|---|---|
| `--with-ngx-src-root=DIR` | nginxのソースツリー | 無し。`configure`は、指定が無いと止まる |
| `--with-ngx-config-opt=OPT` | `make`がnginxの`configure`に渡すオプション | 無し |
| `--enable-dynamic-module` | 動的モジュールとしてビルドする | 静的なモジュール |
| `--with-build-dir=DIR` | `make clobber`が消すビルドのディレクトリ。`build.sh`は`build`か`build_dynamic`を渡し、そこにnginxのソースを置いておく | `build` |
| `--with-openssl-src=DIR` | nginxが一緒にビルドするOpenSSLのソースの場所。nginxの`--with-openssl`の指定にあたる | システムのOpenSSL |
| `--with-openssl-rpath=DIR` | `--with-openssl-src`を付けた動的ビルドが、共有ライブラリを最初に探すディレクトリ。1つの絶対パスで指定し、rootだけが書き込める場所にする([自前のOpenSSLでビルドする](../install/README.md#自前のopensslでビルドする)) | 無し。nginxとモジュールはシステムと同じ場所で探す |
| `--with-openssl-opt=OPTIONS` | OpenSSLのビルドに足すオプション。nginxの`--with-openssl-opt`にあたる。`--with-openssl-src`のときに`configure`が足す`no-autoload-config`と`--openssldir=/etc/ssl`の後ろに付く | 無し |
| `--with-mruby-root=DIR` | ビルドするmrubyのソースツリー | このリポジトリの`mruby/` |
| `--with-mruby-incdir=DIR` | mrubyのインクルードのディレクトリ | `src`、`include`、`build/host/include`。どれもmrubyのツリーの中にある |
| `--with-mruby-libdir=DIR` | `libmruby.a`を置いたディレクトリ | `build/host/lib`。mrubyのツリーの中にある |
| `--with-ndk-root=DIR` | 使う`ngx_devel_kit`のソースツリー | `dependence/ngx_devel_kit` |

## ビルドの<wbr>環境変数

| 変数 | 読むもの | 働き |
|---|---|---|
| `NGINX_CONFIG_OPT_ENV` | `build.sh` | nginxの`configure`のオプションの全部。デフォルトのオプションの代わりに使う。デフォルトは、プレフィックスの`build/nginx`と、`--with-http_stub_status_module`、`--with-stream`、`--without-stream_access_module`、`--with-cc-opt=-fno-common`。動的なビルドのプレフィックスは`build_dynamic/nginx` |
| `NGINX_SRC_ENV` | `build.sh` | `nginx_version`のバージョンをダウンロードする代わりに使う、nginxのソースツリー |
| `BUILD_DYNAMIC_MODULE` | `build.sh` | 値があれば、`build_dynamic/`に動的なモジュールをビルドする |
| `NUM_THREADS_ENV` | `build.sh` | `make`のジョブの数。デフォルトはプロセッサの数の半分 |
| `OPENSSL_SRC_VERSION` | `build.sh` | そのバージョンのOpenSSLをダウンロードし、nginxと一緒にビルドする |
| `NGX_MRUBY_ALLOW_MISSING_CORE_GEMS=1` | `build_config.rb` | `NGX_MRUBY_CORE_GEMS`の名前のうち、ビルドするmrubyに無いものを、通知を出して読み飛ばす |
| `NGX_MRUBY_CFLAGS`、`NGX_MRUBY_LDFLAGS`、`NGX_MRUBY_LIBS` | `build_config.rb` | mrubyのビルドに足すコンパイラのフラグ、リンカのフラグ、ライブラリ |
| `NGX_MRUBY_SYMBOL_MAX` | `build_config.rb` | ワーカーの実行中にスクリプトが作るシンボルの上限(mrubyの`MRB_SYMBOL_MAX`)。10進の数で書き、デフォルトは65536。上限に達すると、mrubyは、どのオブジェクトも参照していないシンボルを解放する。すべて使われていれば、`RuntimeError`(`symbol table overflow`)が発生する。0か負の数では上限が無くなり、ワーカーは終わるまですべてのシンボルを持ち続ける。数でない値ではビルドが止まる。ビルド済みのmrubyは元の上限のままなので、値を変えたら`mruby/build`を消してからビルドする |

## デフォルトの<wbr>mrbgems

デフォルトの`build_config.rb`は、`NGX_MRUBY_CORE_GEMS`が挙げるmrubyのコアのgemに加えて、次のmrbgemsを`libmruby.a`に入れてビルドします。コアのgemの説明は[コアのgem](../install/README.md#コアのgem)にあります。`build_config.rb.lock`は、サードパーティの各gemのコミットを固定します。詳しくは[gemのコミット](../install/README.md#gemのコミットとbuild_configrblock)にあります。

- [`mrbgems/mruby-json`](../../../mrbgems/mruby-json)：`JSON`。mattn/mruby-jsonを決まったコミットで同梱し、このリポジトリの変更を入れたものです。自前の`build_config.rb`には、`conf.gem './mrbgems/mruby-json'`と書いてください
- [`mrbgems/mruby-onig-regexp`](../../../mrbgems/mruby-onig-regexp)：正規表現の`OnigRegexp`。mattn/mruby-onig-regexpを決まったコミットで同梱したもので、Rubyの正規表現エンジンのセキュリティの修正を入れたonigmoを使います。それぞれの部分の出どころは、このディレクトリの`README.md`にあります。開発用のOnigmoやOnigurumaがあるマシンでも、ビルドはこのonigmoを使います(v3.0.0から)
- [`mrbgems/onig-regexp-compat`](../../../mrbgems/onig-regexp-compat)：mruby 4.1のコンパイラが`$1`や`$&`などの特殊変数のために呼ぶメソッドを、mruby-onig-regexpの`MatchData`に定義します。mruby-onig-regexpを使う自前の`build_config.rb`には、このgemも加えてください
- [`matsumotory/mruby-redis`](https://github.com/matsumotory/mruby-redis)：`Redis`。Redisのサーバの応答を、ワーカーの中で1つずつ待つクライアントです。このgemのビルドは、hiredisのライブラリをタグv1.5.0でクローンし、そのコミットを確かめて静的にリンクします。また、このgemが依存するmatsumotory/mruby-pointerもクローンします。`Redis`を呼ぶスクリプトには、動いているRedisのサーバが要ります。
- [`matsumotory/mruby-userdata`](https://github.com/matsumotory/mruby-userdata)：クラスの`Userdata`
- [`matsumotory/mruby-uname`](https://github.com/matsumotory/mruby-uname)：`Uname`
- [`matsumotory/mruby-mutex`](https://github.com/matsumotory/mruby-mutex)：`Mutex`
- [`mrbgems/ngx_mruby_mrblib`](../../../mrbgems/ngx_mruby_mrblib)：ngx_mrubyのクラスのうち、Rubyで書いた部分
- [`mrbgems/core-ext`](../../../mrbgems/core-ext)：mruby 4.1のコアのクラスのメソッドのうち、Rubyと同じ値を返すようにngx_mrubyが変えるもの。`Exception#message`は`to_s`の値を返します。`Array.new`、`Array#index`、`Array#delete`のブロックは`Nginx::Async`で待てます。負の大きさの`Array.new`は`ArgumentError`を出します。`Array#concat`、`String#concat`、`Hash#merge`、`#update`は、いくつでも引数を取ります。`Array#flatten`、`File.expand_path`、`Set#join`の`nil`は、引数の省略と同じです。`Array#fill`は、開始の位置が末尾より後ろなら何も変えません。`Proc#parameters`は、キーワード引数の名前を返します。Array、Hash、Stringのメソッドは、スクリプトがサブクラスに定義した`[]`を呼びません(`obj[key]`は呼びます)。自前の`build_config.rb`では、このgemをコアのgemのすぐ後に書いてください。後に書いたgemが定義するサブクラスの`[]`も、対象になります。
- [`mrbgems/rack-based-api`](../../../mrbgems/rack-based-api)：Rackと互換のAPIの`run`。`env["rack.input"]`が使う`StringIO`は、[`mrbgems/mruby-stringio`](../../../mrbgems/mruby-stringio)が定義します。このディレクトリは、ksss/mruby-stringioを決まったコミットで同梱し、ngx_mrubyの変更を加えたものです。自前の`build_config.rb`でも、mruby-stringioを自分で指定していなければ、このgemと一緒にビルドに入ります
- [`mrbgems/digest`](../../../mrbgems/digest)：`Digest`。MD5、RMD160、SHA1、SHA256、SHA384、SHA512のハッシュをOpenSSL 3のEVPで計算し、HMACを`EVP_MAC`で計算します。HMACのクラスは`Digest::HMAC`です。クラスとメソッドは、v2系のデフォルトのビルドにあるiij/mruby-digestと同じです。
- [`mrbgems/secure-random`](../../../mrbgems/secure-random)：`SecureRandom`。乱数のバイト列をOpenSSLの`RAND_bytes`から取ります。メソッドは、v2系のデフォルトのビルドにあるmonochromegane/mruby-secure-randomと同じです。
- [`mrbgems/mcp`](../../../mrbgems/mcp)：`Nginx::MCP`。Rubyで書いたMCPゲートウェイの部品です。MCPのヘッダとJSON-RPCのボディの照合、プリンシパルとツールごとの上限、同じ呼び出しの繰り返しの検出、`tools/list`の答えのキャッシュ、`access_log`への記録、サービスが遅いときや止まっているときに返すレスポンスを提供します([Nginx::MCP](../../class_and_method/README.md#nginxmcp-module))。
- [`mrbgems/signature`](../../../mrbgems/signature)：`Nginx::Signature`。JWT、署名付きのHTTPリクエスト(RFC 9421)、RSA、ECDSA、Ed25519の署名を、OpenSSL 3のEVPと公開鍵で検証します。公開鍵は、ファイルか発行元のURLから読みます([Nginx::Signature](../../class_and_method/README.md#nginxsignature-module))。このgemは`mrbgems/mruby-json`の`JSON.parse`を呼ぶので、このgemを使う自前の`build_config.rb`には、`mrbgems/mruby-json`も加えてください。

`ENV`、`Process`、`Signal`は、コアのgemのmruby-env、mruby-process、mruby-signalが定義します。v2系では、`ENV`と`Process`をiij/mruby-envとiij/mruby-processが定義していました。`Digest`と`SecureRandom`は、上の一覧にあるこのリポジトリの2つのgemが定義します。v2系では、iij/mruby-digestとmonochromegane/mruby-secure-randomが定義していました。この2つのgemと`mrbgems/signature`のビルドには、OpenSSL 3.0以降が要ります。v2系のデフォルトのビルドには、`Vedis`を定義するmatsumotory/mruby-vedisと、`Cache`を定義するmatsumotory/mruby-localmemcacheも入っていました。v3.0.0では、この2つのgemの行は`build_config.rb`のコメントで、理由は[リリースノート](../../releases/v3.0.0.ja.md#更新前に確認する挙動の変更)にあります。

チェックの`site/scripts/check-reference.mjs`は、この一覧を、`build_config.rb`のhostのビルドにある`conf.gem`の行のうち、コメントでなく条件も無い行と比べます。コメントの行には、mruby-memcachedのような、デフォルトのビルドが入れないgemの名前があります。そのどれかを入れてビルドするには、その行のコメントを外し、`mruby/build`を消してください。その中のmruby-discountは、[今はビルドできません](../use_case/README.md#markdownをhtmlに変換する出力フィルタ)。

## サポートする<wbr>nginxの<wbr>バージョン

v3系がサポートするnginxは、1.30のstableと1.31のmainlineです。CIは、下の表のとおり、この2つでビルドしてテストします。サポートする最も古いバージョンは、nginxが新しいstableの系列を出す毎年4月に上がります。ビルドはnginxのバージョンを確かめません。古いnginxで何が起きるかは、[インストール](../install/README.md#前提)にあります。nginx 1.28か1.26では、v2系を使ってください。nginx 1.24では、v2系はstreamモジュールを入れないときだけビルドできます。測った結果は同じページにあります。

## CIが<wbr>ビルドして<wbr>テストする<wbr>バージョン

ワークフローの`.github/workflows/test.yml`は、全部のセルのマトリクスで、次の組み合わせごとにngx_mrubyをビルドし、`test.sh`を実行します。全部のセルを流すのは、夜間の実行、タグのpush、ラベル`full-matrix`の付いたプルリクエスト、`base`入力のない「Run workflow」です。コードかテストを変えるreadyのプルリクエストは、そのうちの4つを流します。[実行するジョブの選択](../test/README.md#実行するジョブの選択)を参照してください。

| nginx | モジュール | OpenSSL | nginxの動かし方 |
|---|---|---|---|
| 1.31.11, 1.30.9 | 静的と動的 | インストールした3.5.10と、`--with-openssl-src`でnginxに組み込んだ3.5.10 | valgrindか直接 |
| 1.31.11 | 静的 | システムにインストールした3.5.10 | 直接 |

- 夜間の実行では、sanitizerのセルを除く全部のセルで、nginxをvalgrindの下で動かします。ほかの実行では、1.31.11の静的モジュールでインストールしたOpenSSLを使うセルだけを、valgrindの下で動かします。
- sanitizerのセルは、ngx_mruby、mruby、nginxをAddressSanitizerとUndefinedBehaviorSanitizerを付けてビルドします。
- ランナーは、GCC 11とRuby 3.0のUbuntu 22.04です。同梱のmrubyは4.1.1です。`build_config.rb.lock`は、そのバージョンを4.1.1と記録します。
- `nginx_version`は`build.sh`と`test.sh`がダウンロードするバージョン1.31.11を指定します。
