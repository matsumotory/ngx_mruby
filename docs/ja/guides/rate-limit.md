# APIキーごとのレート制限

nginxの`limit_req`は、すべてのワーカーが使う共有メモリのゾーンで、キーごとにリクエストを数え、レートを超えたリクエストを拒否します。キーには、nginxのどの変数でも使えます。Rubyのスクリプトが[`mruby_set`](../../directives/README.md#mruby_set-and-mruby_set_code)でキーを計算すれば、APIキーのような、Rubyがリクエストから取り出した値ごとに制限をかけられます。カウンタはnginxが持ちます。

1日のリクエスト数や予算のように、Rubyが読んで判断する上限には、スクリプトから読めるカウンタが要ります。v3.0.0からは、shared dictにそのカウンタを置けます。shared dictは、nginxの共有メモリに置くキーバリューストアで、すべてのワーカーが読み書きできます。カウンタの置き方は[後の節](#すべてのワーカーで1日のリクエストを数える)にあります。

## どちらを<wbr>使うか

- `limit_req`はレートを制限します。1秒や1分あたりのリクエスト数を決め、それを超えたバーストを遅らせるか拒否します。数えることも拒否することもnginxが行い、数えるためにRubyは動きません。
- v3.0.0から使えるshared dictは、`mruby_shared_dict`で宣言します。shared dictには、Rubyが読んで比べる数を置きます。1日の上限、トークンや金額の予算、プランごとに違う上限などです。数が上限を超えたときに何をするかは、スクリプトが決めます。

## サンプル

`limit_req`は、キーが空のリクエストを数えません。そこでスクリプトは、リクエストヘッダ`X-API-Key`のAPIキーを表で引き、そのキーのクライアントの名前を返します。表に載ったキーの無いリクエストでは、クライアントのアドレスを返します。こうすると、どのリクエストにもキーがあります。ゾーンは、キーごとに1分に1リクエストを許します。nginxは、`limit_req_status 429`と`error_page 429 @limited`に従って、拒否したリクエストのレスポンスをステータス429とJSONのボディにします。

```sample
case: test/t/cases/guides.rb
conf: test/conf/conf.d/75-guide-rate-limit.conf
script: test/html/guide_rate_limit.rb
request: test/html/guide_rate_limit.request
response: test/html/guide_rate_limit.response
```

テストケースはリクエストを2回送ります。1回目のレスポンスは、ボディが`accepted`の200です。同じ1分のうちに送った2回目のリクエストには、上のレスポンスが返ります。その後、作り物のキーを変えながら3回送ります。この3回はアドレスの制限を共有するので、200になるのは最初の1回だけです。

## 気を<wbr>つけること

- 確かめていない値で数えないでください。スクリプトがヘッダの値をそのまま返すと、リクエストのたびに新しい作り物のキーを送るクライアントは、制限にかかりません。
- `mruby_set`はrewriteフェーズで動き、`limit_req`はその後のpreaccessフェーズで動きます。そのため、nginxがリクエストを数えるときには、変数に値が入っています。フェーズの順は[リクエストのフェーズ](../concepts/request-phases.md)にあります。
- カウンタは、Rubyではなくnginxの共有メモリのゾーンにあります。各ワーカーは自分の`mrb_state`を持つので、Rubyのグローバル変数のカウンタでは、1つのワーカーのリクエストしか数えられません。
- `limit_req_zone`は`http`ブロックのディレクティブです。`limit_req`と`limit_req_status`は、`http`ブロック、`server`、`location`に書けます。

## すべての<wbr>ワーカーで<wbr>1日の<wbr>リクエストを<wbr>数える

v3.0.0で入り、v3.0.0-alpha.4から試せます。nginxのワーカーはそれぞれ自分のmrubyの状態を持つので、Rubyのグローバル変数に置いたカウンタは、1つのワーカーのリクエストしか数えません。そのカウンタで上限を判定すると、最大で上限×ワーカー数のリクエストが通ります。v2系のスクリプトには、すべてのワーカーで共有できるカウンタがありません。`http`ブロックで[`mruby_shared_dict`](../../directives/README.md#mruby_shared_dict)によって宣言し、[`Nginx::SharedDict`](../../class_and_method/README.md#nginxshareddict-class)で読むshared dictは、キーと値をnginxの共有メモリに持ちます。どのワーカーも、同じ値を読み書きします。

次のaccessハンドラは、一覧にあるAPIキーごとに、1日に送れるリクエストの数を制限します。`incr`はキーのカウンタに1を足し、足した後の数を返します。上限を超えたリクエストには429を返し、`error_page 429 @over_quota`でJSONのボディを付けます。一覧に無いキーは401になり、エントリは増えません。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/78-guide-daily-quota.conf
script: test/html/guide_daily_quota.rb
request: test/html/guide_daily_quota.request
response: test/html/guide_daily_quota.response
```

テストケースは、上限が2の`demo-free`のリクエストを3回送ります。1回目と2回目のレスポンスは、ボディが`accepted`の200です。3回目のリクエストには、上に示したレスポンスが返ります。

### 気を<wbr>つけること

- 数えるには`incr`を使い、`get`と`set`は使いません。`incr`は、1回の呼び出しの中で、ゾーンのロックを取ったまま値を読み、足し、書きます。`get`の後に`set`で書くと、2つのワーカーに同時に来た2つのリクエストが同じ値を読むため、片方の数が失われます。
- TTLは、`incr`がエントリを作るときに決まり、その後の`incr`では変わりません。そのため`86400`は、毎日0時に戻る上限ではなく、そのキーの最初のリクエストから24時間のウィンドウです。暦の1日で数えるときは、キーに日付を入れ(`"day:#{key}:#{date}"`)、TTLは1日分のままにします。
- リロードでは、ゾーンの名前とサイズが同じならエントリが残ります。サイズを変えたとき、nginxを停止したとき、バイナリを更新したときは、エントリが消えます。
- ゾーンに空きが無いと、`incr`は`Nginx::SharedDict::FullError`を発生させ、ハンドラがrescueしなければリクエストは500になります。このスクリプトのように、`incr`の前にキーを一覧と照合すると、エントリの数はキーの数を超えません。エントリの大きさと、`evict`が役立つ場合は、ディレクティブのリファレンスにあります。
- `stream {}`のスクリプトには`Nginx::SharedDict`がありません。
