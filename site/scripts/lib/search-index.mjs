import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as pagefind from 'pagefind';
// Index Astro output before mark-num-cells, preserving the original order.
//
// The files come back from Pagefind (getFiles) and are written here, not by
// its writeFiles: the service of Pagefind 1.5.2 answers writeFiles while a
// write can still be queued, and close() kills it without waiting, so a
// busy machine now and then left an empty file without an error.
export async function writeSearchIndex(dir, api = pagefind) {
  const out = fileURLToPath(new URL('pagefind/', dir));
  let files;
  try {
    const { index, errors } = await api.createIndex({});
    if (errors.length) throw new Error(errors.join('\n'));
    const added = await index.addDirectory({ path: fileURLToPath(dir) });
    if (added.errors.length) throw new Error(added.errors.join('\n'));
    const read = await index.getFiles();
    if (read.errors.length) throw new Error(read.errors.join('\n'));
    files = read.files;
  } finally {
    await api.close();
  }
  for (const { path: name, content } of files) {
    const file = path.join(out, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  checkSearchIndexFiles(out);
}

// An index with no file or with an empty one stops the build: with an empty
// wasm.unknown.pagefind, the search of the Japanese pages fails, and
// site.yml does not open the search before it deploys. build-v2.mjs also
// calls this after it copies the 2.x build.
export function checkSearchIndexFiles(dir) {
  const files = fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true }).map((f) => path.join(dir, f)).filter((f) => fs.statSync(f).isFile()) : [];
  const empty = files.filter((f) => fs.statSync(f).size === 0);
  if (!files.length) throw new Error(`The search index has no file in ${dir}; build again`);
  if (empty.length) throw new Error(`The search index has empty files, so the search would fail; build again: ${empty.join(', ')}`);
}
