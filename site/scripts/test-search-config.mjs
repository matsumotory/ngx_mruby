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
const full={'pagefind-entry.json':'{}','wasm.unknown.pagefind':'wasm','index/en.pf_index':'index'};
const cases=[[null,full],['create',full],['add',full],['write',full],
 ['no file',{}],['empty file',{...full,'wasm.unknown.pagefind':''}],['empty file',{...full,'index/en.pf_index':''}]];
for(const [fail,files] of cases) {
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'site-search-fixture-'));
 const calls=[];
 const response=stage=>{calls.push(stage);return {errors:stage===fail?['injected failure']:[]};};
 const write=({outputPath})=>{for(const [name,text] of Object.entries(files)){const f=path.join(outputPath,name);fs.mkdirSync(path.dirname(f),{recursive:true});fs.writeFileSync(f,text);}};
 const index={addDirectory:async()=>response('add'),writeFiles:async(o)=>{write(o);return response('write');}};
 const api={createIndex:async()=>({...response('create'),index}),close:async()=>calls.push('close')};
 const run=writeSearchIndex(pathToFileURL(dir+path.sep),api);
 const expected={null:null,'no file':/The search index has no file/,'empty file':/The search index has empty files.*(wasm\.unknown\.pagefind|en\.pf_index)/}[fail];
 if(fail)await assert.rejects(run,expected??/injected failure/);else await run;
 assert.equal(calls.at(-1),'close');assert.equal(calls.filter(x=>x==='close').length,1);
 fs.rmSync(dir,{recursive:true});
}
console.log('search options, Pagefind cleanup and the files of the index: fixtures passed');
