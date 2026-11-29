import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as pagefind from 'pagefind';
// Index Astro output before mark-num-cells, preserving the original order.
export async function writeSearchIndex(dir, api = pagefind) {
  const out = fileURLToPath(new URL('pagefind/', dir));
  try {
    const { index, errors } = await api.createIndex({});
    if (errors.length) throw new Error(errors.join('\n'));
    const added = await index.addDirectory({ path: fileURLToPath(dir) });
    if (added.errors.length) throw new Error(added.errors.join('\n'));
    const written = await index.writeFiles({ outputPath: out });
    if (written.errors.length) throw new Error(written.errors.join('\n'));
  } finally {
    await api.close();
  }
  // After Pagefind has ended, so that every file is written.
  checkSearchIndexFiles(out);
}

// Pagefind reported no error when the /v2/ of a build of 2026-11-29 had an
// empty wasm.unknown.pagefind, with which the search of the Japanese pages
// fails. build-v2.mjs also calls this after it copies the 2.x build.
export function checkSearchIndexFiles(dir) {
  const files = fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true }).map((f) => path.join(dir, f)).filter((f) => fs.statSync(f).isFile()) : [];
  const empty = files.filter((f) => fs.statSync(f).size === 0);
  if (!files.length) throw new Error(`The search index has no file in ${dir}`);
  if (empty.length) throw new Error(`The search index has empty files, so the search would fail; build again: ${empty.join(', ')}`);
}
