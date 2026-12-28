// Additional discovery and full-text views of the canonical Markdown export.
// No summaries replace document bodies; version and language stay explicit.
import { SITE_URL } from './site.mjs';

export function documentationNotice(version, language, developing) {
  if (version === '2.x') return language === 'ja'
    ? 'v2系の保守ブランチの文書です。未リリースの変更を含む場合があります。release_contextと各例の対象バージョンを確認してください。'
    : 'These are docs of the v2 maintenance branch, which may include unreleased changes. Check release_context and the version targeted by each example.';
  if (developing) return language === 'ja'
    ? `v3系は開発中です。安定版のv2系を使う場合は、v2系のドキュメントを読んでください。${SITE_URL}/v2/ja/`
    : `v3 is in development. The current stable release is v2. Read the v2 documentation: ${SITE_URL}/v2/`;
  return language === 'ja'
    ? 'v3系の開発ブランチの文書です。特定のリリースタグの文書ではありません。'
    : 'These are docs of the v3 development branch, not of a specific release tag.';
}

const label = (text) => text.replace(/\s+/g, ' ').replace(/[\\[\]]/g, '\\$&');

// The first sections of llms.txt: the three tasks that the prompts of the
// site let the reader choose from, with the pages to read in order. The
// notes state what a page holds, never what the agent has to do beyond
// reading it. A route without a page is left out here;
// check-docs-export.mjs fails on it.
const TASKS = {
  v3: [
    ['Try it or install it', '手元で試す、入れる', [
      ['guides/gateway', 'the quickest one: an image and one Ruby file with the routes of the models, the token limit of a key and the MCP tools of a client, with the requests to send and the output of each', 'いちばん早く試せる例。モデルの送り先、キーごとのトークンの上限、クライアントごとのMCPツールを1つのRubyのファイルで決める。送るリクエストと、それぞれの出力'],
      ['guides/agent-proxy', 'an example that runs with Docker and mock providers, with a request to send and the log line that names its provider, tokens and price', 'Dockerで動く例と、モックに送るリクエスト、転送先とトークン数と金額が残るログ'],
      ['start', 'a smaller example, in which Ruby chooses one of two mock APIs, with the requests to send and the output of each', '2つのモックから転送先を選ぶ小さな例と、送るリクエスト、それぞれの出力'],
      ['guides/install', 'the requirements, the images, and the build from source or as a dynamic module', '必要な環境、イメージ、ソースからのビルド、動的モジュール'],
      ['reference/build', 'the configure options, the default mrbgems and the tested versions', 'configureのオプション、既定のmrbgem、テストしている版'],
    ]],
    ['Write a configuration', '設定を書く', [
      ['concepts/request-phases', 'the phases in which a script can run, and the directive of each', 'スクリプトを動かせるフェーズと、それぞれのディレクティブ'],
      ['reference/directives', 'the syntax and the contexts of each directive', 'ディレクティブの書式と、書ける場所'],
      ['reference/ruby', 'the classes and methods that a script can call', 'スクリプトから呼べるクラスとメソッド'],
      ['concepts/lifetimes', 'what a worker keeps between requests', 'ワーカーがリクエストの間に持ち続けるもの'],
      ['concepts/async', 'the waits that do not block a worker', 'ワーカーを止めない待ち方'],
    ], 'The pages under Guides cover one task each. The line under a sample names the test that runs it.', '「ガイド」には、用途ごとのページがあります。サンプルの下の行は、それを動かすテストの名前を示します。'],
    ['Move from v2', 'v2系から移る', [
      ['releases/migration', 'the steps for builds, configurations and scripts, and the check of the result', 'ビルド、設定、スクリプトの手順と、結果の確かめ方'],
      ['releases/v3.0.0', 'each behavior change: before, now, what is affected and what to do', '挙動の変更の一覧。それぞれに、変更前と変更後、影響を受けるもの、必要な対応'],
    ]],
  ],
  v2: [
    ['Install it', '入れる', [
      ['guides/install', 'the requirements, and the build from source or as a dynamic module', '必要な環境、ソースからのビルド、動的モジュール'],
    ]],
    ['Write a configuration', '設定を書く', [
      ['reference/directives', 'the syntax and the contexts of each directive', 'ディレクティブの書式と、書ける場所'],
      ['reference/ruby', 'the classes and methods that a script can call', 'スクリプトから呼べるクラスとメソッド'],
      ['guides/use-cases', 'configurations by use case', '用途ごとの設定'],
    ]],
    ['Move to another version', '別の版へ移る', [
      ['releases', 'which release notes to read before an upgrade within v2', 'v2系の中で版を上げる前に、どのリリースノートを読むか'],
      ['/releases/migration', 'the steps from v2 to v3, in the documentation of v3', 'v2系からv3系への手順。v3系の文書'],
    ]],
  ],
};
// [{ name, pages: [{ route, note, elsewhere }], after }] for a version and a
// language. elsewhere: a page of the v3 documentation in the index of v2.
export function llmsTasks(version, language) {
  const ja = language === 'ja' ? 1 : 0;
  return TASKS[version].map(([en, jaName, pages, ...after]) => ({
    name: ja ? jaName : en,
    pages: pages.map(([route, ...notes]) => ({ route: route.replace(/^\//, ''), note: notes[ja], elsewhere: route.startsWith('/') })),
    after: after[ja] ?? null,
  }));
}

// Select translations when present. Missing Japanese translations retain the
// English document, its language and original URLs; never relabel its bytes.
export function languagePages(index, language) {
  const base = `${SITE_URL}${index.documentation_version === '2.x' ? '/v2' : ''}/`;
  const english = index.pages.filter((p) => p.language === 'en');
  if (language === 'en') return english;
  const japanese = index.pages.filter((p) => p.language === 'ja');
  const translated = new Set(japanese.map((p) => p.html_url));
  return [...japanese, ...english.filter((p) => !translated.has(`${base}ja/${p.html_url.slice(base.length)}`))];
}

export function llmsFiles(index, readMarkdown, developing) {
  const version = index.documentation_version === '2.x' ? 'v2' : 'v3';
  const prefix = version === 'v2' ? '/v2' : '';
  const files = new Map();
  for (const language of ['en', 'ja']) {
    const ja = language === 'ja';
    const locale = ja ? '/ja' : '';
    const base = `${SITE_URL}${prefix}${locale}/`;
    const pages = languagePages(index, language).sort((a, b) => a.html_url.localeCompare(b.html_url, 'en'));
    const notice = documentationNotice(index.documentation_version, language, developing);
    const description = version === 'v3'
      ? (ja ? 'AIゲートウェイに特化して開発するnginxモジュール。最初の実装はモデルAPIの中継です。' : 'An nginx module being developed specifically as an AI gateway. The initial implementation is a model API proxy.')
      : (ja ? 'nginxの処理をRubyで拡張するモジュール。' : 'An nginx module for extending request handling with Ruby.');
    const heading = `# ngx_mruby ${ja ? `${version}系` : version}\n\n> ${description}\n\n`;
    const context = ja
      ? '文書の版はリリース系統です。特定のリリースタグではありません。必要条件、実行フェーズ、データの寿命、サンプルの出典を確認してください。計画中・設計中の機能を実装済みとして扱わないでください。未翻訳のページは英語の原文を参照します。'
      : 'The documentation version is a release line, not a release tag. Check prerequisites, execution phase, data lifetime and sample provenance. Planned or under-design features are not implemented contracts. Untranslated pages retain their English source.';
    const snapshot = `Documentation version: ${index.documentation_version}\nChannel: ${index.channel}\nSource revision: ${index.source_revision}\nWorking tree clean: ${index.working_tree_clean}\n`;
    const optional = [
      `- [${ja ? '全文版' : 'Full documentation'}](${base}llms-full.txt): ${ja ? 'この言語の文書本文と出典情報。英語へのフォールバックを含みます。' : 'Complete documents and provenance for this language, including English fallbacks.'}`,
      `- [${ja ? '文書索引のJSON' : 'Document index JSON'}](${SITE_URL}${prefix}/docs-index.json)`,
      `- [${ja ? 'English' : '日本語'}](${SITE_URL}${prefix}${ja ? '' : '/ja'}/llms.txt)`,
      `- [${version === 'v3' ? 'v2' : 'v3'} ${ja ? 'の文書' : 'documentation'}](${SITE_URL}${version === 'v3' ? '/v2' : ''}${locale}/llms.txt)`,
    ].join('\n');
    const routeOf = (p) => p.html_url.slice(`${SITE_URL}${prefix}/`.length).replace(/^ja(\/|$)/, '').replace(/\/$/, '');
    const noteOf = (p) => `${ja && p.language === 'en' ? 'English; 未翻訳のため英語の原文' : p.language}${p.unreleased_release ? (ja ? '。未リリース' : '; unreleased') : ''}`;
    const tasks = llmsTasks(version, language).flatMap(({ name, pages: listed, after }) => {
      const items = listed.flatMap(({ route, note, elsewhere }) => {
        if (elsewhere) return [`- [${ja ? '移行ガイド' : 'Migration guide'}](${SITE_URL}/markdown${locale}/${route}.md): ${note}`];
        const page = pages.find((p) => routeOf(p) === route);
        return page ? [`- [${label(page.title)}](${page.markdown_url}): ${note} (${noteOf(page)})`] : [];
      });
      return items.length ? [`## ${name}\n\n${items.join('\n')}${after ? `\n\n${after}` : ''}`] : [];
    });
    const groups = [
      [ja ? 'はじめる' : 'Start here', (r) => ['', 'docs', 'start'].includes(r)],
      [ja ? 'ガイド' : 'Guides', (r) => r.startsWith('guides/')],
      [ja ? 'リファレンスと概念' : 'Reference and concepts', (r) => /^(reference|concepts)(\/|$)/.test(r)],
      [ja ? 'プロジェクト' : 'Project', (r) => !/^releases(\/|$)/.test(r)],
      [ja ? 'リリース' : 'Releases', () => true],
    ];
    const remaining = new Set(pages);
    const lists = [];
    for (const [name, matches] of groups) {
      const group = [...remaining].filter((p) => matches(routeOf(p)));
      if (!group.length) continue;
      lists.push(`## ${name}\n\n${group.map((p) => {
        remaining.delete(p);
        return `- [${label(p.title)}](${p.markdown_url}): ${noteOf(p)}`;
      }).join('\n')}`);
    }
    files.set(`${locale.slice(1)}${locale ? '/' : ''}llms.txt`, `${heading}Base URL: ${base}\n\n${notice}\n\n${context}\n\n${snapshot}\n${[...tasks, ...lists].join('\n\n')}\n\n## Optional\n\n${optional}\n`);
    const fullIntro = ja
      ? '以下は文書の全文です。各文書のメタデータにあるhtml_urlが、本文の相対リンクと節へのリンクの基準です。source_pathとsource_revisionは出典を示します。英語の原文を日本語に見せかけていません。'
      : 'Complete documents follow. Resolve relative links and section fragments against each document’s html_url in its metadata. source_path and source_revision identify provenance. English fallbacks are not presented as translations.';
    const bodies = pages.map((p) => `<!-- BEGIN DOCUMENT ${p.markdown_url} -->\n\n${readMarkdown(p).trimEnd()}\n\n<!-- END DOCUMENT ${p.markdown_url} -->`).join('\n\n');
    files.set(`${locale.slice(1)}${locale ? '/' : ''}llms-full.txt`, `${heading}${notice}\n\n${context}\n\n${snapshot}\n${fullIntro}\n\n${bodies}\n`);
  }
  return files;
}
