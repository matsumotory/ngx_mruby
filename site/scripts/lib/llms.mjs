// Additional discovery and full-text views of the canonical Markdown export.
// No summaries replace document bodies; version and language stay explicit.
import { SITE_URL } from './site.mjs';

export function documentationNotice(version, language, developing) {
  if (version === '2.x') return language === 'ja'
    ? 'v2系の保守ブランチの文書です。未リリースの変更を含む場合があります。release_contextと各例の対象バージョンを確認してください。'
    : 'These are docs of the v2 maintenance branch, which may include unreleased changes. Check release_context and the version targeted by each example.';
  if (developing) return language === 'ja'
    ? `v3系は開発中です。現在の安定版はv2系です。安定版は、v2系のドキュメントを読んでください。${SITE_URL}/v2/ja/`
    : `v3 is in development. The current stable release is v2. Read the v2 documentation: ${SITE_URL}/v2/`;
  return language === 'ja'
    ? 'v3系の開発ブランチの文書です。特定のリリースタグの文書ではありません。'
    : 'These are docs of the v3 development branch, not of a specific release tag.';
}

const label = (text) => text.replace(/\s+/g, ' ').replace(/[\\[\]]/g, '\\$&');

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
    const groups = [
      [ja ? 'はじめる' : 'Start here', (r) => ['', 'docs', 'start'].includes(r)],
      [ja ? 'ガイド' : 'Guides', (r) => r.startsWith('guides/')],
      [ja ? 'リファレンスと概念' : 'Reference and concepts', (r) => /^(reference|concepts)(\/|$)/.test(r)],
      [ja ? 'リリース' : 'Releases', (r) => /^releases(\/|$)/.test(r)],
      [ja ? 'プロジェクト' : 'Project', () => true],
    ];
    const remaining = new Set(pages);
    const lists = [];
    for (const [name, matches] of groups) {
      const group = [...remaining].filter((p) => matches(p.html_url.slice(`${SITE_URL}${prefix}/`.length).replace(/^ja\/?/, '').replace(/\/$/, '')));
      if (!group.length) continue;
      lists.push(`## ${name}\n\n${group.map((p) => {
        remaining.delete(p);
        const fallback = ja && p.language === 'en' ? 'English; 未翻訳のため英語の原文' : p.language;
        const status = p.unreleased_release ? (ja ? '。未リリース' : '; unreleased') : '';
        return `- [${label(p.title)}](${p.markdown_url}): ${fallback}${status}`;
      }).join('\n')}`);
    }
    files.set(`${locale.slice(1)}${locale ? '/' : ''}llms.txt`, `${heading}Base URL: ${base}\n\n${notice}\n\n${context}\n\n${snapshot}\n${lists.join('\n\n')}\n\n## Optional\n\n${optional}\n`);
    const fullIntro = ja
      ? '以下は文書の全文です。各文書のメタデータにあるhtml_urlが、本文の相対リンクと節へのリンクの基準です。source_pathとsource_revisionは出典を示します。英語の原文を日本語に見せかけていません。'
      : 'Complete documents follow. Resolve relative links and section fragments against each document’s html_url in its metadata. source_path and source_revision identify provenance. English fallbacks are not presented as translations.';
    const bodies = pages.map((p) => `<!-- BEGIN DOCUMENT ${p.markdown_url} -->\n\n${readMarkdown(p).trimEnd()}\n\n<!-- END DOCUMENT ${p.markdown_url} -->`).join('\n\n');
    files.set(`${locale.slice(1)}${locale ? '/' : ''}llms-full.txt`, `${heading}${notice}\n\n${context}\n\n${snapshot}\n${fullIntro}\n\n${bodies}\n`);
  }
  return files;
}
