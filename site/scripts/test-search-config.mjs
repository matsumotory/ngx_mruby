import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { pagefindOptions } from '../src/search-config.mjs';
import { writeSearchIndex } from './lib/search-index.mjs';
assert.deepEqual(pagefindOptions.ranking, { pageLength:.1,termFrequency:.1,termSaturation:2,termSimilarity:9,diacriticSimilarity:.8 });
const config=fs.readFileSync(new URL('../astro.config.mjs',import.meta.url),'utf8');
const ui=fs.readFileSync(new URL('../src/own/Search.astro',import.meta.url),'utf8');
assert.doesNotMatch(config,/@astrojs\/starlight|NGX_MRUBY_SITE_SHELL/);
assert.match(ui,/new PagefindUI\(\{\s*\.\.\.pagefindOptions,/);
// The stub answers getFiles as Pagefind does (path and content of each file).
const full={'pagefind-entry.json':'{}','wasm.unknown.pagefind':'wasm','index/en.pf_index':'index'};
const cases=[[null,full],['create',full],['add',full],['get',full],
 [/The search index has no file/,{}],
 [/The search index has empty files.*[\\/]wasm\.unknown\.pagefind$/,{...full,'wasm.unknown.pagefind':''}],
 [/The search index has empty files.*[\\/]index[\\/]en\.pf_index$/,{...full,'index/en.pf_index':''}]];
for(const [fail,files] of cases) {
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'site-search-fixture-'));
 try {
  const calls=[];
  const response=stage=>{calls.push(stage);return {errors:stage===fail?['injected failure']:[]};};
  const index={addDirectory:async()=>response('add'),getFiles:async()=>({...response('get'),files:Object.entries(files).map(([name,text])=>({path:name,content:Buffer.from(text)}))})};
  const api={createIndex:async()=>({...response('create'),index}),close:async()=>calls.push('close')};
  const run=writeSearchIndex(pathToFileURL(dir+path.sep),api);
  if(fail)await assert.rejects(run,fail instanceof RegExp?fail:/injected failure/);else {
   await run;
   for(const [name,text] of Object.entries(files))assert.equal(fs.readFileSync(path.join(dir,'pagefind',name),'utf8'),text);
  }
  assert.equal(calls.at(-1),'close');assert.equal(calls.filter(x=>x==='close').length,1);
 } finally {
  fs.rmSync(dir,{recursive:true});
 }
}
console.log('search options, Pagefind cleanup and the files of the index: fixtures passed');
