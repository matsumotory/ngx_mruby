// The controls under the title of every page made from a Markdown source
// (site/DESIGN.md, "Handing a page to an agent"): copy a prompt that names
// the page, copy the page's Markdown, or open the prompt in an agent.
// src/components/PageActions.astro renders them, and
// scripts/check-page-actions.mjs compares the built pages and the clipboard
// with this file. The prompts say what to read, ask the reader for the goal,
// and ask the agent to show its work before it runs or changes anything.
import { namesMoveTarget } from './release-notes.mjs';
import { SITE_URL } from './site.mjs';

// The task that a page serves, by route without the /ja/ prefix. A page of
// a new group stops the build until it has a kind here.
const SETUP = ['start', 'guides/install', 'guides/gateway', 'guides/agent-proxy', 'reference/build'];
const GENERAL = ['', 'docs', 'glossary', 'security', 'contributing'];
export function promptKind(route) {
  const page = route.replace(/^ja(\/|$)/, '');
  if (SETUP.includes(page)) return 'setup';
  if (page === 'releases' || page.startsWith('releases/')) return 'upgrade';
  if (page === 'concepts' || page === 'security/trust-boundary' || /^(guides|reference|concepts)\//.test(page)) return 'configure';
  if (GENERAL.includes(page) || page.startsWith('contributing/')) return 'general';
  throw new Error(`scripts/lib/page-actions.mjs: no kind of prompt for the page /${route}/`);
}

// A | is a place where a Japanese line may break (<wbr> on the page). It is
// not part of the copied text. A URL ends at a space, never at a
// punctuation mark, so that a client that links it keeps it whole.
const PROMPTS = {
  en: {
    setup: ({ page, index }) => [
      `Read ${page} and help me run ngx_mruby.`,
      'What I want: (write it here; if this is empty, ask me)',
      '- First check that I have what it needs.',
      `- Use ${index} to find the other pages you need.`,
      '- Show me what you will install, the files it creates and the ports it uses. Run it after I approve.',
      '- Compare the output with the output in the document, and show me any difference.',
    ],
    configure: ({ page, index, v2Index }) => [
      `Use ${page} to help me configure my nginx.`,
      'What I want: (write it here; if this is empty, ask me)',
      `- First check my current configuration and the versions of nginx and ngx_mruby.${v2Index ? ` If it is v2, use the documents in ${v2Index} instead.` : ''}`,
      `- Use ${index} to find the other pages you need.`,
      ...(v2Index ? ['- Tell me when you use a feature that the documents mark as in development or planned.'] : []),
      '- Show me the configuration and the Ruby script as a diff, with one request that passes and one that is refused, to check it.',
      '- Do not apply it to a running nginx until nginx -t passes and I approve.',
    ],
    upgrade: ({ page, index, named }) => [
      `Read ${page} and help me prepare to move ngx_mruby to ${named ? 'this' : 'a newer'} version.`,
      `- First check the version that I run. Use ${index} to find the release notes of the versions in between.`,
      '- Check my configuration, Ruby scripts and build settings, and list only the changes that apply to me, with file and line.',
      '- For each one, show the diff and how to check it.',
      '- Try it somewhere else. Do not change my current environment.',
      '- Collect what I have to decide and ask me first.',
    ],
    general: ({ page, index }) => [
      `Read ${page} and help me.`,
      'What I want: (write it here; if this is empty, ask me)',
      `- Use ${index} to find the other pages you need.`,
      '- Show me what you will do before you run or change anything.',
    ],
  },
  ja: {
    setup: ({ page, index }) => [
      `${page} を|読んで、|ngx_mrubyを|動かすのを|手伝って。`,
      'したいこと: (ここに書く。|空なら私に|聞いて)',
      '- 先に、|必要な物が|そろっているかを|確かめて。',
      `- ほかに要るページは ${index} から|選んで読んで。`,
      '- 入れる物、|作られる|ファイル、|使うポートを|見せて。|私が|承認してから|実行して。',
      '- 出力を|文書の|出力と|比べて、|違いが|あれば|見せて。',
    ],
    configure: ({ page, index, v2Index }) => [
      `${page} を|参考に、|私のnginxの|設定を|手伝って。`,
      'したいこと: (ここに書く。|空なら私に|聞いて)',
      `- 先に、|いまの設定と、|nginxとngx_mrubyの|版を|確かめて。${v2Index ? `|v2系なら ${v2Index} の|文書を|使って。` : ''}`,
      `- ほかに要るページは ${index} から|選んで読んで。`,
      ...(v2Index ? ['- 開発中や|計画中と|書かれた|機能を|使うときは、|そう言って。'] : []),
      '- 設定と|Rubyの|スクリプトを|差分で|見せて。|通る|リクエストと|止まる|リクエストを|1つずつ送る|確かめ方も|付けて。',
      '- nginx -t が|通り、|私が|承認するまで、|動いているnginxに|反映しないで。',
    ],
    upgrade: ({ page, index, named }) => [
      `${page} を|読んで、|ngx_mrubyを|${named ? 'この版' : '新しい版'}へ|移す準備を|手伝って。`,
      `- 先に、|いま使っている|版を|確かめて。|間の版の|リリースノートは ${index} から|選んで読んで。`,
      '- 私の設定、|Rubyの|スクリプト、|ビルドの設定を|調べて、|当てはまる|変更だけを、|ファイルと行で|一覧にして。',
      '- それぞれに、|直す差分と、|確かめ方を|付けて。',
      '- いまの環境は|変えないで、|別の場所で|試して。',
      '- 私が決めることは、|先に|まとめて|聞いて。',
    ],
    general: ({ page, index }) => [
      `${page} を|読んで、|手伝って。`,
      'したいこと: (ここに書く。|空なら私に|聞いて)',
      `- ほかに要るページは ${index} から|選んで読んで。`,
      '- 実行や|変更の前に、|内容を|見せて。',
    ],
  },
};

export const PAGE_ACTION_LABELS = {
  en: {
    prompt: 'Copy prompt', page: 'Copy page', claude: 'Open in Claude Code', codex: 'Open in Codex',
    copying: 'Copying', copied: 'Copied', failed: 'Failed', select: 'Could not copy. Copy the selected text.',
  },
  ja: {
    prompt: 'プロンプトをコピー', page: 'ページをコピー', claude: 'Claude Codeで開く', codex: 'Codexで開く',
    copying: 'コピー中', copied: 'コピーしました', failed: 'コピー失敗', select: 'コピーできません。選んだ文を写してください',
  },
};

// The two forms that put a text into the input box of an agent, each
// documented by its maker (read on 2026-12-24):
// - claude://code/new?q= : https://support.claude.com/en/articles/14729294-open-claude-desktop-with-a-link
// - codex://new?prompt= : https://learn.chatgpt.com/docs/reference/commands
// https://claude.ai/code?prompt= is documented as well, but opens a cloud
// session, whose default network access does not reach this site
// (https://code.claude.com/docs/en/cloud-environments#access-levels).
export const claudeLink = (text) => `claude://code/new?q=${encodeURIComponent(text)}`;
export const codexLink = (text) => `codex://new?prompt=${encodeURIComponent(text)}`;

// lang: the language of the page's interface. route: the route of the page
// of the manifest that the built page shows (the English page on a page
// under /ja/ without a Japanese source). base: '' or '/v2'. tags: the git
// tags of the repository.
export function pageActions({ lang, route, base, tags }) {
  const markdown = `${base}/markdown/${route || 'index'}.md`;
  const locale = lang === 'ja' ? '/ja' : '';
  const kind = promptKind(route);
  const lines = PROMPTS[lang][kind]({
    page: SITE_URL + markdown,
    index: `${SITE_URL}${base}${locale}/llms.txt`,
    v2Index: base ? null : `${SITE_URL}/v2${locale}/llms.txt`,
    named: namesMoveTarget(route, base ? tags.filter((tag) => tag.startsWith('v2.')) : tags),
  });
  const marked = lines.join('\n');
  const text = marked.replaceAll('|', '');
  return { kind, markdown, text, phrases: marked.split('|'), claude: claudeLink(text), codex: codexLink(text) };
}
