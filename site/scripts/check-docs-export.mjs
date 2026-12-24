// Check version isolation and source fidelity of the machine-readable output.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { elements, readHtml } from './lib/html.mjs';
import { distDir, GITHUB_URL, htmlFiles, manifestFile, pageOfRoute, repoDir, SITE_URL, v2ManifestFile } from './lib/site.mjs';
import { loadSample, parseSampleBlock } from './lib/samples.mjs';
import { parseMarkdown } from './lib/markdown.mjs';

import { documentationNotice, llmsTasks } from './lib/llms.mjs';
import { noteVersion, repoTags, unreleasedNote } from './lib/release-notes.mjs';
import { releaseState } from './lib/release-state.mjs';
const problems = [];
const v2 = JSON.parse(fs.readFileSync(v2ManifestFile, 'utf8'));
let checked = 0;
for (const spec of [
  { version: '3.x', channel: 'development', prefix: '', repo: repoDir, revision: execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(), manifest: JSON.parse(fs.readFileSync(manifestFile, 'utf8')) },
  { version: '2.x', channel: 'maintenance', prefix: '/v2', repo: v2.tree, revision: v2.commit, manifest: v2.pages },
]) {
  const root = path.join(distDir, spec.prefix);
  const index = JSON.parse(fs.readFileSync(path.join(root, 'docs-index.json'), 'utf8'));
  const tags = repoTags(spec.repo);
  const developing = spec.version === '3.x' && !tags.includes('v3.0.0');
  const where = `${spec.version} export`;
  if (index.schema_version !== 1 || index.documentation_version !== spec.version || index.channel !== spec.channel || index.source_revision !== spec.revision) problems.push(`${where}: index version/revision mismatch`);
  const release = spec.version === '2.x' ? releaseState(spec.repo, 2) : null;
  if (JSON.stringify(index.release_context) !== JSON.stringify(release)) problems.push(`${where}: release context mismatch`);
  if (index.documentation_notice !== documentationNotice(spec.version, 'en', developing)) problems.push(`${where}: index documentation notice mismatch`);
  const clean = execFileSync('git', ['-C', spec.repo, 'status', '--porcelain', '--untracked-files=all'], { encoding: 'utf8' }).trim() === '';
  if (index.working_tree_clean !== clean) problems.push(`${where}: index clean state mismatch`);
  const expected = spec.manifest.filter((p) => !p.home);
  if (index.pages.length !== expected.length) problems.push(`${where}: incomplete page index`);
  const seen = new Set();
  for (const page of expected) {
    const html = `${SITE_URL}${spec.prefix}/${page.route ? `${page.route}/` : ''}`;
    const matches = index.pages.filter((p) => p.html_url === html);
    if (matches.length !== 1) { problems.push(`${where}: expected one entry for ${html}`); continue; }
    const entry = matches[0];
    if (seen.has(entry.markdown_url)) problems.push(`${where}: duplicate Markdown URL`);
    seen.add(entry.markdown_url);
    if (entry.language !== page.lang || entry.source_path !== page.source || entry.source_revision !== spec.revision || entry.documentation_version !== spec.version || entry.channel !== spec.channel || entry.working_tree_clean !== clean || entry.title !== page.title || entry.last_updated !== (page.lastUpdated ?? null)) problems.push(`${where}: metadata mismatch for ${page.source}`);
    if (JSON.stringify(entry.release_context) !== JSON.stringify(release)) problems.push(`${where}: page release context mismatch`);
    if (entry.documentation_notice !== documentationNotice(spec.version, page.lang, developing)) problems.push(`${where}: page documentation notice mismatch for ${page.source}`);
    const note = noteVersion(page.route);
    if (JSON.stringify(entry.unreleased_release) !== JSON.stringify(note ? unreleasedNote(note, tags) : null)) problems.push(`${where}: release-note status mismatch for ${page.source}`);
    const expectedPath = `${spec.prefix}/markdown/${page.route || 'index'}.md`;
    if (entry.markdown_url !== SITE_URL + expectedPath) problems.push(`${where}: wrong version/path for ${page.source}`);
    const text = fs.readFileSync(path.join(distDir, expectedPath), 'utf8');
    const front = /^---\n([\s\S]*?)\n---\n\n/.exec(text);
    if (!front) { problems.push(`${where}: missing metadata for ${page.source}`); continue; }
    const meta = Object.fromEntries(front[1].split('\n').map((line) => { const at = line.indexOf(': '); return [line.slice(0, at), JSON.parse(line.slice(at + 2))]; }));
    for (const [key, value] of Object.entries(entry)) if (JSON.stringify(meta[key]) !== JSON.stringify(value)) problems.push(`${where}: index/Markdown differ for ${page.source} ${key}`);
    const source = fs.readFileSync(path.join(spec.repo, page.source), 'utf8');
    if (createHash('sha256').update(source).digest('hex') !== entry.source_sha256) problems.push(`${where}: wrong source hash for ${page.source}`);
    const committed = execFileSync('git', ['-C', spec.repo, 'show', `${spec.revision}:${page.source}`], { encoding: 'utf8' });
    const atRevision = source === committed;
    const sourceUrl = atRevision ? `${GITHUB_URL}/blob/${spec.revision}/${page.source}` : null;
    if (entry.source_at_revision !== atRevision || entry.source_url !== sourceUrl) problems.push(`${where}: source revision state mismatch for ${page.source}`);
    const canonical = path.join(path.dirname(manifestFile), spec.prefix ? 'markdown-v2' : 'markdown', `${page.route || 'index'}.md`);
    if (text.slice(front[0].length) !== fs.readFileSync(canonical, 'utf8')) problems.push(`${where}: incomplete or changed body for ${page.source}`);
    const tree = parseMarkdown(source);
    for (const node of tree.children) {
      if (node.type !== 'code' || node.lang !== 'sample') continue;
      const sample = loadSample(parseSampleBlock(node.value, page.source), spec.repo, page.source);
      for (const item of sample.shown) if (!text.includes(item.text.replace(/\n$/, ''))) problems.push(`${where}: missing tested fixture ${item.file}`);
      if (!text.includes(sample.commit) || !text.includes(sample.date) || !text.includes(sample.spec.case)) problems.push(`${where}: missing sample provenance for ${page.source}`);
    }
    checked++;
  }
  for (const language of ['en', 'ja']) {
    const locale = language === 'ja' ? '/ja' : '';
    const llmsPath = `${spec.prefix}${locale}/llms.txt`;
    const fullPath = `${spec.prefix}${locale}/llms-full.txt`;
    const texts = [llmsPath, fullPath].map((file) => {
      const text = fs.readFileSync(path.join(distDir, file), 'utf8');
      if (text.charCodeAt(0) !== 0xfeff) problems.push(`${file}: missing UTF-8 BOM for text/plain hosts without a charset`);
      return text.replace(/^\uFEFF/, '');
    });
    const [llms, full] = texts;
    const title = `# ngx_mruby ${spec.version === '2.x' ? 'v2' : 'v3'}${language === 'ja' ? '系' : ''}\n`;
    const notice = documentationNotice(spec.version, language, developing);
    for (const [name, text] of [[llmsPath, llms], [fullPath, full]]) {
      if (!text.startsWith(title) || !text.includes(notice) || !text.includes(`Source revision: ${spec.revision}\n`) || !text.includes(`Working tree clean: ${clean}\n`)) problems.push(`${name}: missing version, notice or source state`);
    }
    const expectedPages = expected.filter((p) => p.lang === language || language === 'ja' && p.lang === 'en' && !expected.some((other) => other.route === `ja${p.route ? `/${p.route}` : ''}`));
    const entries = expectedPages.map((p) => index.pages.find((entry) => entry.source_path === p.source));
    const linksOf = (markdown) => {
      const urls = [];
      const walk = (node) => { if (node.type === 'link') urls.push(node.url); for (const child of node.children ?? []) walk(child); };
      walk(parseMarkdown(markdown));
      return urls;
    };
    // The tasks come first, each with its pages in reading order; the list
    // of every document follows.
    const tasks = llmsTasks(spec.version === '2.x' ? 'v2' : 'v3', language);
    const [, ...sections] = llms.split(/\n(?=## )/);
    for (const [i, task] of tasks.entries()) {
      const want = task.pages.map(({ route, elsewhere }) => elsewhere
        ? `${SITE_URL}/markdown${locale}/${route}.md`
        : entries.find((entry) => entry.html_url === `${SITE_URL}${spec.prefix}${entry.language === 'ja' ? '/ja' : ''}/${route}/`)?.markdown_url ?? `no page for ${route}`);
      if (!sections[i]?.startsWith(`## ${task.name}\n`) || linksOf(sections[i]).join(' ') !== want.join(' ')) problems.push(`${llmsPath}: the task "${task.name}" does not list ${want.join(' ')}`);
    }
    const documentLinks = linksOf(sections.slice(tasks.length).join('\n')).filter((url) => url.includes('/markdown/'));
    const llmsLinks = linksOf(llms);
    if (documentLinks.length !== entries.length || new Set(documentLinks).size !== entries.length) problems.push(`${llmsPath}: wrong or duplicate document count`);
    for (const entry of entries) {
      if (!documentLinks.includes(entry.markdown_url)) problems.push(`${llmsPath}: missing ${entry.markdown_url}`);
      if (entry.unreleased_release && !llms.split('\n').some((line) => line.includes(`](${entry.markdown_url})`) && line.includes(language === 'ja' ? '未リリース' : 'unreleased'))) problems.push(`${llmsPath}: unlabelled unreleased notes`);
      const begin = `<!-- BEGIN DOCUMENT ${entry.markdown_url} -->\n\n`;
      const end = `\n\n<!-- END DOCUMENT ${entry.markdown_url} -->`;
      const at = full.indexOf(begin);
      const stop = full.indexOf(end, at + begin.length);
      const md = fs.readFileSync(path.join(distDir, new URL(entry.markdown_url).pathname), 'utf8');
      if (at < 0 || stop < 0 || full.slice(at + begin.length, stop) !== md.trimEnd() || full.indexOf(begin, at + begin.length) !== -1) problems.push(`${fullPath}: incomplete, changed or duplicate body for ${entry.source_path}`);
      if (language === 'ja' && entry.language === 'en' && !llms.includes(`](${entry.markdown_url}): English; 未翻訳`)) problems.push(`${llmsPath}: unlabelled English fallback`);
    }
    if ((full.match(/^<!-- BEGIN DOCUMENT /gm) ?? []).length !== entries.length) problems.push(`${fullPath}: wrong full-document count`);
    for (const url of llmsLinks) {
      const target = new URL(url);
      if (target.origin !== SITE_URL || !fs.existsSync(path.join(distDir, decodeURIComponent(target.pathname)))) problems.push(`${llmsPath}: missing local export ${url}`);
    }
    if (!llmsLinks.includes(`${SITE_URL}${fullPath}`) || !llmsLinks.includes(`${SITE_URL}${spec.prefix}/docs-index.json`)) problems.push(`${llmsPath}: missing full or JSON index link`);
  }
  for (const file of htmlFiles(root)) {
    if (release && file !== '404.html') {
      const markup = fs.readFileSync(path.join(root, file), 'utf8');
      for (const value of [release.latest_release_tag, ...release.unreleased_versions]) if (!markup.includes(value)) problems.push(`${where}: ${file} misses release context ${value}`);
      if (['2.x, the current release', '2.xは現在のリリース', 'v2, the current release', 'v2系は現在のリリース'].some((text) => markup.includes(text))) problems.push(`${where}: ${file} mislabels a branch as a release`);
    }
    const headLinks = elements(readHtml(path.join(root, file))).filter((e) => e.tagName === 'link');
    const locale = file.startsWith('ja/') ? '/ja' : '';
    if (!headLinks.some((e) => e.properties?.rel?.includes('describedby') && e.properties?.href === `${spec.prefix}${locale}/llms.txt`)) problems.push(`${where}: ${file} lacks its llms discovery link`);
    if (file === '404.html') continue;
    const route = file === 'index.html' ? '' : file.slice(0, -'/index.html'.length);
    const { page, fallback } = pageOfRoute(spec.manifest, route);
    const links = elements(readHtml(path.join(root, file))).filter((e) => e.tagName === 'a');
    const md = links.find((e) => String(e.properties?.className ?? '').includes('doc-markdown'));
    if (page && !page.home) {
      const want = `${spec.prefix}/markdown/${page.route || 'index'}.md`;
      if (!headLinks.some((e) => e.properties?.rel?.includes('alternate') && e.properties?.type === 'text/markdown' && e.properties?.href === want)) problems.push(`${where}: ${file} lacks its Markdown alternate`);
      if (md?.properties?.href !== want) problems.push(`${where}: ${file} does not link to its ${fallback ? 'English fallback' : 'own'} Markdown`);
    }
    // The llms.txt of the footer leads to the JSON index (checked above).
    if (!links.some((e) => e.properties?.href === `${spec.prefix}${locale}/llms.txt`)) problems.push(`${where}: ${file} has no link to the llms.txt of its version and language`);
  }
}
for (const problem of problems) console.error(problem);
if (problems.length) process.exit(1);
console.log(`check-docs-export: ${checked} pages; versions, revisions, languages, source hashes, complete bodies, tested sample bytes/provenance and fallback links pass; 8 localized/versioned llms files start with the pages of three tasks and retain complete bodies and working discovery links`);
