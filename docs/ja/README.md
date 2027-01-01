# ドキュメント

nginxにngx_mrubyを組み込み、リクエストの処理をRubyで書く方法を紹介します。対象は<strong>v3系の開発ブランチ<code>next</code></strong>です。[安定版のv2系の文書](https://ngx.mruby.org/v2/ja/)もあります。

## 動く例を<wbr>試す

- [AIゲートウェイの規則をRubyで決める](guides/gateway/README.md)。イメージと1つのファイルで、モデルの送り先を替え、上限を超えたキーを断り、クライアントごとにMCPツールを選びます。
- [Dockerでモデルの振り分けを試す](start/README.md#モデルで転送先を選ぶ)。Rubyの設定を変えて同じリクエストを送り、転送先の違いを確認できます。
- [手元のnginxにインストールする](install/README.md)。ライブラリの要件とビルド手順を示します。

## モデルAPIを<wbr>中継する

- [プロキシを起動して使用量を確認する](guides/agent-proxy.md)
- [モデルの振り分けと予算管理の設定例を読む](guides/proxy-examples.md)
- [ストリームからトークン数を読み取る](guides/event-filter.md)
- [OpenTelemetryでリクエストを追跡する](guides/observability.md)

## アプリに<wbr>規則を加える

### 接続とアクセス制御

- [接続元に応じてアクセスを拒否する](guides/access-control.md)
- [APIキーごとにリクエスト数を制限する](guides/rate-limit.md)
- [署名付きのリクエストでエージェントを見分ける](guides/signed-agents.md)：リクエストに署名するクローラーやエージェントごとの制限（v3.0.0-rc.5以降）
- [TCPの接続元を確認する](guides/tcp.md)
- [サーバー名でTLS証明書を選ぶ](guides/certificate-lookup.md)

### 転送先の選択

- [HTTPリクエストの転送先を選ぶ](guides/routing.md)
- [mruby 4.1のパターンマッチで振り分ける](guides/pattern-matching.md)
- [転送先に送るヘッダを設定する](guides/upstream-headers.md)
- [JSONボディから値を1つ取り出す](guides/body-json.md)
- [テナントとプランをアクセスログに残す](guides/access-log.md)

### レスポンスの処理

- [最初のバイトまでのタイムアウトを設定する](guides/first-byte-deadline.md)
- [サブリクエストの結果から応答を作る](guides/subrequest.md)
- [ハンドラからHTTPのAPIを呼ぶ](guides/http-api.md)（v3.0.0-rc.5以降）
- [ストリーミングのレスポンスにガードレールを付ける](guides/event-guardrail.md)（v3.0.0-rc.5以降）
- [フィルタでレスポンスボディを書き換える](guides/body-filter.md)
- [レスポンスボディ全体を読む](guides/body-reader.md)（v3.0.0-rc.1以降）

### MCPのサービス

- [nginxでMCPのサービスを守る](guides/mcp-gateway.md)：ヘッダの照合、呼び出し回数の上限、`tools/list`のキャッシュ、ログ（v3.0.0-rc.4以降）
- [MCPのツールをテナントごとに認可する](guides/mcp-tool-authorization.md)：MCPサーバーの前での、プロファイルごとのツールの判断、テナントの照合、`tools/list`のピン留め（v3.0.0-rc.4以降）
- [MCPのクライアントごとにツールを出し分ける](guides/mcp-tool-profiles.md)：ルートかアクセストークンで決めるプロファイルごとの、1つのMCPのサービスのツールの一覧と呼び出し（v3.0.0-rc.5以降）
- [nginxでアクセストークンを検証する](guides/verify-tokens.md)：accessハンドラでの、発行元の公開鍵を使ったJWTの署名、発行元、audienceの検証（v3.0.0-rc.5以降）

<a id="apiやビルド設定を調べる"></a>

## APIと<wbr>ビルド設定

- [ディレクティブ](../directives/README.md)：nginxがRubyを呼ぶ場所と設定。
- [Rubyのクラスとメソッド](../class_and_method/README.md)：ハンドラで使えるAPI。
- [ビルドの設定](reference/build.md)：コンパイル時のオプションと組み込むgem。
- [用語集](glossary.md)：モデルAPI、MCP、エージェントと通信の種類。
- [llms.txt](https://ngx.mruby.org/ja/llms.txt)と[JSONの索引](https://ngx.mruby.org/docs-index.json)：このバージョンの全ページのMarkdown。

<a id="リクエストの流れを理解する"></a>

## リクエストの流れ

- [リクエストのフェーズ](concepts/request-phases.md)：ハンドラの実行順。
- [ヘッダ・ボディ断片の制約](concepts/filters.md)。
- [ブロックせずに待つ](concepts/async.md)：nginxへ処理を委ねる方法。
- [ライフタイム](concepts/lifetimes.md)：ワーカー内の共有状態とリクエスト単位の状態。

## 運用と<wbr>アップグレード

- [リリースノート](../releases/README.md)：挙動の変更。
- [GitHubのリリース](https://github.com/matsumotory/ngx_mruby/releases)：各バージョンのタグとソース。
- [更新のしかた](install/README.md#更新のしかた)：モジュールを置き換え、nginxを再起動して、動いているバージョンを確かめます。
- [v2系からの移行](migration/README.md)：v3系へ移る際に必要な変更。
- [信頼境界](../security/trust-boundary.md)：モジュールと各スクリプトが検証する範囲。
- [セキュリティポリシー](../../SECURITY.md)：サポート対象と非公開での脆弱性報告。

## 開発計画を<wbr>確認する

- [AIゲートウェイとサイトのアクセス制御の計画](guides/edge-control.md)

<a id="開発に参加し進捗を追う"></a>

## 開発への参加と進捗

- [開発に参加する](../../CONTRIBUTING.md)：変更の範囲、レビュー、貢献の手順。
- [テスト](../test/README.md)：テストの種類と実行方法。
- [`next`のCI](https://github.com/matsumotory/ngx_mruby/actions/workflows/test.yml?query=branch%3Anext)：開発ブランチの状態。
- [開発の手順](../DEVELOPMENT.md)：ブランチの運用と共同作業の引継ぎ。
- [現在の作業](../HANDOFF.md)：ブランチの先頭、開いているプルリクエスト、これから始められる作業と待っている作業。
- [ブランチの運用](../../README.md#branch-strategy)：保守・開発系列。
- [その他のユースケース](use_case/README.md)：追加の例と、それぞれの前提。

## ライセンス

ngx_mrubyは[MITライセンス](../../MITL)で提供します。
