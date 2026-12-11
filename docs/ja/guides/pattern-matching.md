# パターンマッチを使う

v3.0.0で入り、v3.0.0-alpha.5で試せます。v3.0.0は、mruby 4.1.1を同梱します。v2系が同梱するのはmruby 3.3.0です。スクリプトでは、mruby 3.3.0より後に加わった文法を使えます。パターンマッチ(`case`と`in`)と、ブロックの引数を表す`it`がその例です。mruby 3.4から4.1までに増えたメソッドも使えます。v2系では、メソッドとパスの要素で処理を分けるスクリプトは、`if`とインデックスで1つずつ比べることになります。

## サンプル

`/v1/`のcontentハンドラは、メソッドとパスの要素を配列のパターンで照合し、注文のidをパターンの中で変数に束縛します。クエリは、`it`を使うブロックで読みます。どのパターンにも合わないリクエストには404を返します。

```sample
label: development
case: test/t/cases/guides.rb
conf: test/conf/conf.d/83-guide-pattern-matching.conf
script: test/html/guide_pattern_matching.rb
request: test/html/guide_pattern_matching.request
response: test/html/guide_pattern_matching.response
```

テストケースは、どのパターンにも合わない`POST /v1/orders/42`も送り、404を受け取ります。

## 気を<wbr>つけること

- Hashのパターン(`in {model: String}`)が照合するのは、Symbolのキーです。`JSON.parse`はStringのキーを返すので、その結果は、配列のパターンで照合するか、先に`[]`で値を取り出してから照合します。
- v2系でも動かすスクリプトでは、この文法を使えません。mruby 3.3.0では、nginxが設定やスクリプトを読み込むときに、この文法が構文エラーになります。
- mruby 4.1で変わったのは文法だけではありません。スクリプトから見える変更は、[v3.0.0のリリースノート](../../releases/v3.0.0.ja.md#同梱のmrubyが330から411になる561-678-917-988)と[v2系からの移行](../migration/README.md#スクリプト)にあります。
- v3.0.0-alpha.5までのプレリリースは、同じ文法を持つmruby 4.1.0-rc2を同梱しています。
