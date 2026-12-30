// Measurements, not acceptance checks. See art/README.md. No page or shader is changed on disk.
import { once } from 'node:events';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { serve } from './lib/serve.mjs';

const SITE = fileURLToPath(new URL('..', import.meta.url));
const MOMENTS = '5:0,24.3:0.12,27.1:0.12,45:0,57:0.05,60:0,64.8:0,65.2:0,65.4:0.02,65.8:0,66.2:0,72.4:0.1,74.6:0.1,76.3:0.1,80:0.08,99:0.06,102.3:0.07,105:0.06,106.5:0,109:0,118:0';
const HELP = `Usage: node site/scripts/home-lab.mjs PART [options]

Built dist, Node of site/.node-version, site's Playwright, and Chrome or Chromium
with a graphics processor are required. No software rendering. Exit 77 means the
browser, graphics processor or GPU timer is unavailable, not a passing result.
Output is JSON lines. Times are in ms, but for the film time (0 to 120, which a run
goes through in 40 s), and "second" and "elapsed" of a run, in s. Shares are from 0 to 1.
All but files and first draw the pixels that the page draws at rest: the easing for a
device that is late for long is off.

  seconds  Count lights (uCount/uDirect), pictures per frame, frames without their
           picture and DOM changes.
    node site/scripts/home-lab.mjs seconds --window phone --held 40
  cost     Time of the graphics processor for a draw at rest, in motion, and one new
           picture (take + chart); and for picture and draw together (both), by the
           clock, with what the browser needs to hand them over.
    node site/scripts/home-lab.mjs cost --at 65.4:0.02 --without 'lights=uCount\\s*>\\s*0=>false' --dist before/dist --other after/dist
  same     Compare the same moments; RGB PSNR in dB, mean absolute difference,
           share changed, share with mean difference > 8/255, and worst tiles.
    node site/scripts/home-lab.mjs same --dist before/dist --other after/dist --out site/build-screenshots/same
  where    Mark a fragment path in magenta; count pixels and touched 8 x 4 groups.
           Replacement must set labMark=true where that path runs. Only fragment
           shaders of the final picture can be marked. Patterns see built GLSL.
    node site/scripts/home-lab.mjs where 'edge=bright<=0.0\\)\\{=>bright<=0.0){labMark=true;' --at 65.4:0.02
  pace     One complete run (film time 0 to 120, in about 40 s), median and p95 of the
           gaps between frames for each second.
           Free by default; --screen uses a real visible window and its refresh.
    node site/scripts/home-lab.mjs pace --free --window pc --rate 120
    node site/scripts/home-lab.mjs pace --screen --rate 120
  files URL  First visit: how many picture bundles come in which size, and the last
             ones. files-*.json has the request, finish and bytes of each.
    node site/scripts/home-lab.mjs files https://ngx.mruby.org/ --line 100:30
  trace    No measurement: serves the built dist with a script in it that says here what
           a browser does, such as Safari in a simulator: each event (byPage: a script
           of the page made it), scrollY, the window and the film time. Open the address that it says. Ctrl-C ends it.
    node site/scripts/home-lab.mjs trace
  first URL  PNGs at device pixels from first paint to 3 s after loading opens.
             Says where the words went after the first paint (nowhere, if all is
             well), the state/paint times and the captures that differ most from the
             one before. A computer's window has a scrollbar that takes its place
             from the page. first.json has all of it.
    node site/scripts/home-lab.mjs first https://ngx.mruby.org/ja/ --window 1536x730@1 --line 50:30 --without-face 'Hiragino Sans'

Common: --dist DIR (default site/dist), --window phone|pc|WxH@DPR
  phone = 402x690@3 with touch; pc = 1512x860@2. Custom windows use desktop input.
  --channel chrome|chromium (default chrome; chromium uses Playwright's browser)
  --out DIR, an empty one (default: the next site/build-screenshots/home-lab/PART-N)
  --at T:MOVED,... (film time 0..120, motion since the preceding frame)
  --without 'NAME=REGEX=>TEXT;;REGEX=>TEXT' (repeat for separate cost variants)
  Replacements are global JavaScript regexes, without slash delimiters. Quote them.
  Unmatched replacements and shader errors fail. --held MS is for seconds only.
  --rate HZ sets the budget; screen lateness is > 1.5 periods (default observed Hz).
  Free pace reports gaps above the budget (default 120 Hz), not screen lateness.
  --without-face NAME takes a face out of the page, for first only (repeat it): the
  page as on a system that has no such face.
  --line MBIT:LATENCY uses Mbit/s and ms, for files and first. files defaults to both
  windows; other parts default to phone, except first/pace which default to pc.
  same composites canvas alpha over the page background. Inspect worst.png as well
  as the numbers. These measurements never replace the home-page checks.
`;

export function replacement(text) {
  const eq = text.indexOf('=');
  if (eq < 1 || !/^[\w-]+$/.test(text.slice(0, eq))) throw new Error('replacement needs NAME=REGEX=>TEXT');
  const cuts = text.slice(eq + 1).split(';;').map((one) => {
    const at = one.indexOf('=>');
    if (at < 1) throw new Error('each replacement needs REGEX=>TEXT');
    const from = one.slice(0, at), to = one.slice(at + 2);
    new RegExp(from, 'g');
    return [from, to];
  });
  return { name: text.slice(0, eq), cuts };
}

export function options(args) {
  const { values: v, positionals: p } = parseArgs({ args, allowPositionals: true, options: {
    help: { type: 'boolean' }, dist: { type: 'string' }, other: { type: 'string' }, out: { type: 'string' },
    window: { type: 'string' }, channel: { type: 'string', default: 'chrome' }, at: { type: 'string' },
    without: { type: 'string', multiple: true }, held: { type: 'string' }, rate: { type: 'string' },
    free: { type: 'boolean' }, screen: { type: 'boolean' }, line: { type: 'string' }, 'without-face': { type: 'string', multiple: true },
  } });
  if (v.help) return { help: true };
  const [part, arg] = p;
  if (!['seconds', 'cost', 'same', 'where', 'pace', 'files', 'trace', 'first'].includes(part)) throw new Error('choose a part; see --help');
  const permitted = { other: ['cost', 'same'], at: ['cost', 'same', 'where'], without: ['cost'], held: ['seconds'], rate: ['pace'], free: ['pace'], screen: ['pace'], line: ['files', 'first'], 'without-face': ['first'] };
  for (const [key, parts] of Object.entries(permitted)) if (v[key] !== undefined && !parts.includes(part)) throw new Error(`--${key} is not for ${part}`);
  if (p.length !== (['files', 'first', 'where'].includes(part) ? 2 : 1)) throw new Error(`${part}: wrong number of arguments; see --help`);
  if (part === 'same' && (!v.dist || !v.other || !v.out)) throw new Error('same needs --dist, --other and --out');
  if (v.screen && v.free) throw new Error('choose --screen or --free');
  if (!['chrome', 'chromium'].includes(v.channel)) throw new Error('--channel is chrome or chromium');
  const positive = (n) => Number.isFinite(n) && n > 0;
  const window = v.window ?? (['pace', 'first'].includes(part) ? 'pc' : 'phone');
  const spec = { phone: '402x690@3', pc: '1512x860@2' }[window] ?? window;
  const match = /^(\d+)x(\d+)@(\d+(?:\.\d+)?)$/.exec(spec);
  if (!match || !match.slice(1).map(Number).every(positive)) throw new Error('--window needs phone, pc or WxH@DPR');
  const [, width, height, dpr] = match.map(Number);
  const held = Number(v.held ?? 0), rate = v.rate === undefined ? null : Number(v.rate);
  if (!Number.isFinite(held) || held < 0 || (rate !== null && !positive(rate))) throw new Error('invalid --held or --rate');
  const at = (v.at ?? (part === 'cost' ? '24.3:0.12,57:0.05,65.4:0.02,74.6:0.1,102.3:0.07' : MOMENTS)).split(',').map((one) => {
    if (!/^\d+(?:\.\d+)?:-?\d+(?:\.\d+)?$/.test(one)) throw new Error('--at needs T:MOVED,...');
    const pair = one.split(':').map(Number);
    if (!pair.every(Number.isFinite) || pair[0] > 120) throw new Error('film time must be between 0 and 120');
    return pair;
  });
  const variants = (v.without ?? []).map(replacement);
  if (new Set(['base', ...variants.map((one) => one.name)]).size !== variants.length + 1) throw new Error('variant names must be unique and not base');
  let line;
  if (v.line) {
    line = v.line.split(':').map(Number);
    if (line.length !== 2 || !positive(line[0]) || !Number.isFinite(line[1]) || line[1] < 0) throw new Error('--line needs MBIT:LATENCY');
  }
  if (['files', 'first'].includes(part) && !/^https?:$/.test(new URL(arg).protocol)) throw new Error('URL must use HTTP or HTTPS');
  return { ...v, part, arg, window, explicitWindow: Boolean(v.window), at, held, rate, variants, line,
    mark: part === 'where' ? replacement(arg) : null,
    view: { viewport: { width, height }, deviceScaleFactor: dpr, isMobile: window === 'phone', hasTouch: window === 'phone' },
    dist: path.resolve(v.dist ?? path.join(SITE, 'dist')), other: v.other && path.resolve(v.other),
    out: v.out && path.resolve(v.out),
  };
}

// Pure pixel arithmetic, also used by first. Inputs have already been composited.
export function difference({ a, b, width, height }) {
  if (a.length !== width * height * 4 || b.length !== a.length) throw new Error('picture sizes differ');
  let sum = 0, squared = 0, changed = 0, above8 = 0, max = 0;
  const across = Math.ceil(width / 64), tiles = Array.from({ length: across * Math.ceil(height / 64) }, () => [0, 0]);
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
    const i = (y * width + x) * 4;
    let d = 0;
    for (let c = 0; c < 3; c++) { const v = Math.abs(a[i + c] - b[i + c]); d += v / 3; squared += v * v; }
    sum += d; changed += d > 0; above8 += d > 8; max = Math.max(max, d);
    const tile = tiles[Math.floor(y / 64) * across + Math.floor(x / 64)]; tile[0] += d; tile[1]++;
  }
  const pixels = width * height, mse = squared / (pixels * 3), worst = tiles.reduce((best, t, i) => t[0] / t[1] > tiles[best][0] / tiles[best][1] ? i : best, 0);
  return { db: mse === 0 ? 'Infinity' : 10 * Math.log10(255 ** 2 / mse), mean: sum / pixels, changed: changed / pixels, above8: above8 / pixels, max,
    worst: { x: worst % across * 64, y: Math.floor(worst / across) * 64, mean: tiles[worst][0] / tiles[worst][1] } };
}

export function instrument({ cuts, mark, held, count, fixed }) {
  if (fixed) window.ngxFilmAnyway = 1;
  const lab = window.lab = { hits: cuts.map(() => 0), now: { lights: {}, pictures: 0, most: 0, without: 0, dom: {}, starts: [] } };
  lab.raf = window.requestAnimationFrame.bind(window);
  // A reader who rests is taken to a place near by. With `still`, the page takes each scroll for one that comes later than now,
  // and stays at the moment. Nothing but its listener for scroll sees that clock.
  const clock = performance.now.bind(performance);
  performance.now = () => clock() + (lab.ahead ?? 0);
  addEventListener('scroll', () => {
    if (!lab.still) return;
    lab.ahead = 1e7;
    setTimeout(() => { lab.ahead = 0; });
  }, { capture: true, passive: true });
  // Stop application callbacks while a single, isolated GPU operation is measured.
  window.requestAnimationFrame = (call) => lab.raf(function next(now) {
    lab.ahead = 0;
    if (lab.paused) lab.raf(next); else call(now);
  });
  const proto = WebGL2RenderingContext.prototype, shaderSource = proto.shaderSource;
  proto.shaderSource = function (shader, text) {
    let touched = false;
    cuts.forEach(([from, to], i) => {
      const re = new RegExp(from, 'g'), n = [...text.matchAll(re)].length;
      lab.hits[i] += n; touched ||= n > 0;
      text = text.replace(re, to);
    });
    if (mark && touched) {
      if (this.getShaderParameter(shader, this.SHADER_TYPE) !== this.FRAGMENT_SHADER || !/out\s+vec4\s+color\s*;/.test(text) || !text.includes('uMix')) throw new Error('where needs the final picture fragment shader (color, uMix); use cost for other passes');
      // The marker may be set inside a helper before main, so declare it before all functions.
      text = text.replace(/(#version[^\n]*\n)/, '$1bool labMark=false;\n').replace(/void\s+main\s*\(\s*\)/, 'void labOriginal()');
      text += '\nvoid main(){labOriginal();color=labMark?vec4(1.0,0.0,1.0,1.0):vec4(0.0,0.0,0.0,1.0);}';
    } else if (mark && text.includes('uColorA') && text.includes('uSeed') && !text.includes('uMix')) {
      // The flat picture behind gaps in the machine must not supply false magenta pixels.
      text = text.replace(/void\s+main\s*\(\s*\)/, 'void labOriginal()');
      text += '\nvoid main(){labOriginal();color=vec4(0.0,0.0,0.0,1.0);}';
    }
    return shaderSource.call(this, shader, text);
  };
  if (cuts.length) {
    const compile = proto.compileShader;
    proto.compileShader = function (shader) {
      compile.call(this, shader);
      if (!this.getShaderParameter(shader, this.COMPILE_STATUS)) lab.failure = `shader replacement failed: ${this.getShaderInfoLog(shader)}`;
    };
  }
  if (count) {
    const names = new Map(), { getUniformLocation, uniform1i, texImage2D } = proto;
    proto.getUniformLocation = function (program, name) { const at = getUniformLocation.call(this, program, name); if (at) names.set(at, name); return at; };
    proto.uniform1i = function (at, value) { const name = names.get(at); if (['uCount', 'uDirect'].includes(name)) lab.now.lights[name] = Math.max(lab.now.lights[name] ?? 0, value); return uniform1i.call(this, at, value); };
    proto.texImage2D = function (...args) { if (args.at(-1) instanceof VideoFrame) lab.now.pictures++; return texImage2D.apply(this, args); };
    for (const event of ['transitionrun', 'animationstart']) addEventListener(event, (e) => lab.now.starts.push(`${e.target.nodeName}.${e.target.getAttribute?.('class') ?? ''}:${e.propertyName ?? e.animationName}`), true);
  }
  if (held) {
    const Own = window.VideoDecoder;
    window.VideoDecoder = class extends Own {
      constructor({ output, error }) {
        const queue = []; let timer;
        super({ output: (frame) => { queue.push(frame); timer ??= setTimeout(() => { timer = undefined; for (const one of queue.splice(0)) output(one); }, held); }, error });
      }
    };
  }
}

const say = (row) => console.log(JSON.stringify(row));
const unavailable = (message) => Object.assign(new Error(message), { code: 77 });

async function open(browser, o, url, cuts = []) {
  const context = await browser.newContext(o.screen ? { viewport: null } : o.view);
  const page = await context.newPage();
  page.on('pageerror', (e) => { page.problem ??= e.message; });
  await page.addInitScript(instrument, { cuts, mark: Boolean(o.mark), held: o.held, count: o.part === 'seconds', fixed: !['files', 'first'].includes(o.part) });
  // Probe before navigation so a software renderer cannot supply plausible timings.
  const supported = await page.evaluate(() => {
    const gl = document.createElement('canvas').getContext('webgl2', { failIfMajorPerformanceCaveat: true });
    if (!gl) return false;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const name = ext && gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
    const hardware = name && !/swiftshader|llvmpipe|softpipe|swrast|lavapipe|basic render|software/i.test(name);
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return Boolean(hardware);
  });
  if (!supported) { await context.close(); throw unavailable('WebGL 2 with a hardware graphics processor is required. Enable graphics acceleration in Chrome/Chromium on a machine with a processor.'); }
  page.contextOwner = context;
  if (url) {
    await page.goto(url);
    await page.waitForFunction(() => lab.failure || (window.ngxHome?.film?.film && !('loading' in document.documentElement.dataset)), null, { timeout: 60_000 });
    const failure = await page.evaluate(() => lab.failure);
    if (failure) throw new Error(failure);
    await page.evaluate(async (keepPictures) => {
      const player = window.ngxHome.film;
      const { screen } = player.film, show = screen.show, take = screen.take;
      lab.show = show; lab.take = take;
      lab.pictures = new WeakMap();
      screen.show = function (all) { lab.last = all; return show.call(this, all); };
      screen.take = function (room, frame, ...args) {
        if (keepPictures && frame instanceof VideoFrame) { lab.pictures.get(room)?.close(); lab.pictures.set(room, frame.clone()); }
        return take.call(this, room, frame, ...args);
      };
      await player.film.reel.bringAll(Infinity, () => {}, { patient: Infinity, longest: 120_000 });
      lab.draw = (t, moved) => {
        const { reel } = player.film, place = reel.placeOf(t), i = Math.floor(place);
        const a = reel.get(i), b = reel.get(Math.min(i + 1, reel.count - 1));
        if (!a || !b || !lab.last) throw new Error('the two pictures of the moment are not ready');
        const all = { ...lab.last, time: t, a, b, k: place - i, part: lab.part, turn: Math.round(place), moved };
        screen.show(all);
        return all;
      };
    }, o.part === 'cost');
    if (page.problem) throw new Error(page.problem);
    const hits = await page.evaluate(() => lab.hits);
    if (hits.some((n) => !n)) throw new Error('a shader replacement matched nothing; inspect the built GLSL');
  }
  return page;
}

/**
 * The page at a moment of the film, and nothing goes on there. Gives what is drawn. `like` is what another page gave for the
 * same moment: this one has to draw the same pictures in the same place, or the two cannot be compared.
 */
async function moment(page, [time, moved], like) {
  await page.evaluate((time) => {
    lab.paused = false;
    lab.still = true;
    window.ngxHome.film.goTo(time);
    window.ngxHome.film.wake();
  }, time);
  await page.waitForFunction(() => {
    const p = window.ngxHome.film, r = p.film.reel, i = Math.floor(r.placeOf(p.time));
    return p.time === p.goal && !r.isPutting && ['full', 'fine'].includes(p.shown) && r.get(i) && r.get(Math.min(i + 1, r.count - 1)) && lab.last?.time === p.time;
  }, null, { timeout: 30_000, polling: 100 });
  const { at, ...input } = await page.evaluate(([time, moved, part]) => {
    lab.paused = true;
    lab.part = part ?? lab.last.part;
    const at = lab.last.time, far = Math.max(...lab.last.part.map((n, i) => Math.abs(n - lab.part[i])));
    const all = lab.draw(time, moved), canvas = document.querySelector('.screen'), room = (one) => [one.time, one.width, one.height];
    return { at, far, time, moved, k: all.k, part: all.part, a: room(all.a), b: room(all.b), size: [canvas.width, canvas.height], shown: window.ngxHome.film.shown };
  }, [time, moved, like?.part]);
  if (Math.abs(at - time) > 0.05) throw new Error(`the page does not stop at ${time}, but at ${at.toFixed(2)}: choose another moment`);
  const { far, ...own } = input;
  if (like && (far > 0.001 || JSON.stringify(own) !== JSON.stringify(like))) throw new Error(`different picture inputs at ${time}: ${JSON.stringify([like, input])}`);
  return own;
}

async function run(page, seconds) {
  let timer;
  try { return await Promise.race([page.evaluate(async (count) => {
    const player = window.ngxHome.film, rows = [], reset = () => ({ lights: {}, pictures: 0, most: 0, without: 0, dom: {}, starts: [] });
    let observer;
    if (count) {
      observer = new MutationObserver((all) => { for (const { target, attributeName, type } of all) {
        const e = target.nodeType === 1 ? target : target.parentElement;
        const key = `${e?.tagName}.${e?.getAttribute('class') ?? ''} ${attributeName ?? type}`;
        lab.now.dom[key] = (lab.now.dom[key] ?? 0) + 1;
      } });
      observer.observe(document.documentElement, { subtree: true, attributes: true, childList: true, characterData: true });
    }
    player.goTo(0);
    await new Promise((r) => setTimeout(r, 800));
    lab.now = reset();
    let second = 0, previousPictures = 0, gaps = [], from = performance.now(), last = from;
    const record = () => { rows.push({ second, time: player.time, gaps, ...(count ? lab.now : {}) }); lab.now = reset(); previousPictures = 0; gaps = []; };
    player.toggle();
    while (player.isRunning) {
      await new Promise(lab.raf);
      const now = performance.now();
      gaps.push(now - last); last = now;
      lab.now.most = Math.max(lab.now.most, lab.now.pictures - previousPictures); previousPictures = lab.now.pictures;
      if (player.shown === 'near') lab.now.without++; // The frame had to do with another picture than its own, as #gauge counts it.
      if (now - from >= (second + 1) * 1000) { record(); second = Math.floor((now - from) / 1000); }
      if (now - from > 120_000 || document.hidden) throw new Error('run stopped: hidden page or more than 120 seconds');
    }
    if (gaps.length) record();
    observer?.disconnect();
    const c = document.querySelector('.screen');
    return { rows, elapsed: (performance.now() - from) / 1000, window: [innerWidth, innerHeight, devicePixelRatio], size: [c.width, c.height] };
  }, seconds), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('run did not finish in 120 seconds; keep its window visible')), 120_000); })]); }
  finally { clearTimeout(timer); }
}

async function cost(page, at, like) {
  let input = await moment(page, at, like);
  if (!await page.evaluate(() => Boolean(lab.pictures.get(lab.last.a)))) {
    // Opening pictures can predate the hooks. Leave that run, then decode it again.
    await moment(page, [at[0] < 60 ? 118 : 5, 0]);
    input = await moment(page, at, like);
  }
  const result = await page.evaluate(async ([time, moved]) => {
    const { screen, reel } = window.ngxHome.film.film, gl = document.querySelector('.screen').getContext('webgl2');
    const ext = gl.getExtension('EXT_disjoint_timer_query_webgl2');
    if (!ext) return null;
    const all = lab.draw(time, moved), frame = lab.pictures.get(all.a);
    if (!frame) throw new Error('no decoded picture retained at this moment; choose a later moment after the opening pictures');
    const room = screen.room(), pictureTime = all.a.time;
    const picture = () => {
      lab.take.call(screen, room, frame, pictureTime);
      if (!screen.chart) return; // a build before #1149, in which take did both
      room.time = null;
      screen.chart(room, pictureTime);
    };
    // Allocate once, outside the query. The upload and map still run for every sample.
    picture();
    const jobs = { rest: () => lab.show.call(screen, { ...all, moved: 0 }), motion: () => lab.show.call(screen, all), picture,
      both: () => { picture(); lab.show.call(screen, { ...all, a: room }); } };
    const samples = Object.fromEntries(Object.keys(jobs).map((k) => [k, []])), BOTH = 6;
    const settle = () => { // Chrome does not wait in finish(). It does for a pixel.
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(4));
    };
    try {
      for (let n = 0; n < 17; n++) for (const [name, work] of Object.entries(jobs)) {
        await new Promise(lab.raf);
        if (gl.isContextLost() || gl.getParameter(ext.GPU_DISJOINT_EXT)) throw new Error('GPU timing is disjoint; repeat this run');
        // A processor with little to do slows down, and everything looks dearer than in the page. So it is busy before, and
        // it has done with that when the measurement begins.
        for (let i = 0; i < 3; i++) work();
        settle();
        if (name === 'both') { // Of work that goes from one texture to the next, the timer loses a part. The clock has all of it.
          const from = performance.now();
          for (let i = 0; i < BOTH; i++) work();
          settle();
          if (n >= 2) samples.both.push((performance.now() - from) / BOTH);
          continue;
        }
        const q = gl.createQuery();
        try {
          gl.beginQuery(ext.TIME_ELAPSED_EXT, q);
          try { work(); } finally { gl.endQuery(ext.TIME_ELAPSED_EXT); }
          gl.flush();
          const until = performance.now() + 10_000;
          while (!gl.getQueryParameter(q, gl.QUERY_RESULT_AVAILABLE)) {
            if (gl.isContextLost() || performance.now() > until) throw new Error('GPU query did not finish');
            await new Promise((r) => setTimeout(r, 4));
          }
          if (gl.getParameter(ext.GPU_DISJOINT_EXT)) throw new Error('GPU timing is disjoint; repeat this run');
          if (n >= 2) samples[name].push(gl.getQueryParameter(q, gl.QUERY_RESULT) / 1e6);
        } finally { gl.deleteQuery(q); }
      }
      return { samples, picture: [frame.displayWidth, frame.displayHeight], pictureTime };
    } finally { screen.drop(room); }
  }, at);
  if (!result) throw unavailable('cost needs EXT_disjoint_timer_query_webgl2. Use Chrome/Chromium with a supported graphics processor; Safari has no GPU timer.');
  return { input, ...result };
}

const quantile = (all, p) => all.toSorted((a, b) => a - b)[Math.min(all.length - 1, Math.floor(all.length * p))];
const stats = (all) => ({ low: quantile(all, 0.25), median: quantile(all, 0.5), p95: quantile(all, 0.95) });
const png = (data) => Buffer.from(data.split(',').at(-1), 'base64');

async function picture(page, at, like) {
  const input = await moment(page, at, like);
  const data = await page.evaluate(([t, moved]) => {
    lab.draw(t, moved);
    const source = document.querySelector('.screen'), canvas = document.createElement('canvas');
    canvas.width = source.width; canvas.height = source.height;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#000'; ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = getComputedStyle(source.closest('.stage')).backgroundColor;
    ctx.fillRect(0, 0, canvas.width, canvas.height); ctx.drawImage(source, 0, 0);
    return canvas.toDataURL();
  }, at);
  return { input, data };
}

// Canvas owns all decoding, differences and crops. No image package or Python.
async function compare(page, a, b) {
  return page.evaluate(async ([a, b]) => {
    const read = async (src) => { const img = new Image(); img.src = src; await img.decode(); const c = document.createElement('canvas'); c.width = img.width; c.height = img.height; c.getContext('2d').drawImage(img, 0, 0); return c; };
    const [one, two] = await Promise.all([read(a), read(b)]), { width, height } = one;
    if (width !== two.width || height !== two.height) throw new Error('picture sizes differ');
    const result = window.labDifference({ a: one.getContext('2d').getImageData(0, 0, width, height).data, b: two.getContext('2d').getImageData(0, 0, width, height).data, width, height });
    const w = Math.min(320, width), h = Math.min(420, height), x = Math.max(0, Math.min(width - w, result.worst.x + 32 - w / 2)), y = Math.max(0, Math.min(height - h, result.worst.y + 32 - h / 2));
    const c = document.createElement('canvas'); c.width = w * 2; c.height = h + 24; const ctx = c.getContext('2d');
    ctx.fillStyle = '#000'; ctx.fillRect(0, 0, c.width, c.height); ctx.fillStyle = '#fff'; ctx.fillText('before', 8, 16); ctx.fillText('after', w + 8, 16);
    ctx.drawImage(one, x, y, w, h, 0, 24, w, h); ctx.drawImage(two, x, y, w, h, w, 24, w, h);
    return { ...result, crop: { x, y, width: w, height: h }, image: c.toDataURL() };
  }, [a, b]);
}

async function where(page, at) {
  const input = await moment(page, at);
  const result = await page.evaluate(([t, moved]) => {
    lab.draw(t, moved);
    const canvas = document.querySelector('.screen'), gl = canvas.getContext('webgl2'), w = canvas.width, h = canvas.height, pixels = new Uint8Array(w * h * 4), groups = new Set();
    gl.readPixels(0, 0, w, h, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    let count = 0; const across = Math.ceil(w / 8);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const i = (y * w + x) * 4;
      if (pixels[i] > 200 && pixels[i + 1] < 40 && pixels[i + 2] > 200) { count++; groups.add(Math.floor(y / 4) * across + Math.floor(x / 8)); }
    }
    return { share: count / (w * h), groups: groups.size / (across * Math.ceil(h / 4)), image: canvas.toDataURL() };
  }, at);
  return { input, ...result };
}

/** A first visit, on the line of --line */
async function giveLine(client, { line }) {
  await client.send('Network.enable');
  await client.send('Network.setCacheDisabled', { cacheDisabled: true });
  if (line) await client.send('Network.emulateNetworkConditions', { offline: false, latency: line[1], downloadThroughput: line[0] * 125000, uploadThroughput: line[0] * 125000 });
}

async function files(browser, o) {
  for (const window of o.explicitWindow ? [o.window] : ['phone', 'pc']) {
    const view = options(['files', o.arg, '--window', window]).view;
    const page = await open(browser, { ...o, view });
    try {
      const client = await page.contextOwner.newCDPSession(page), asked = new Map(), pending = new Set();
      await giveLine(client, o);
      const from = performance.now();
      client.on('Network.requestWillBeSent', ({ requestId, request }) => {
        const m = /\/(pc|phone)-(av1|h265)-(small|full|fine)-(\d+)\.[^/]+\.bin$/.exec(request.url);
        if (m) { asked.set(requestId, { file: new URL(request.url).pathname.split('/').at(-1), size: m[3], at: performance.now() - from, received: 0 }); pending.add(requestId); }
      });
      client.on('Network.responseReceived', ({ requestId, response }) => { const row = asked.get(requestId); if (row) { row.status = response.status; row.expected = Number(response.headers['content-length'] ?? response.headers['Content-Length']) || null; } });
      client.on('Network.dataReceived', ({ requestId, dataLength }) => { const row = asked.get(requestId); if (row) row.received += dataLength; });
      client.on('Network.loadingFinished', ({ requestId, encodedDataLength }) => { const row = asked.get(requestId); if (row) { row.finished = performance.now() - from; row.bytes = encodedDataLength; pending.delete(requestId); } });
      client.on('Network.loadingFailed', ({ requestId, errorText }) => { const row = asked.get(requestId); if (row) { row.error = errorText; pending.delete(requestId); } });
      await page.goto(o.arg);
      await page.waitForFunction(() => window.ngxHome?.film?.film && !('loading' in document.documentElement.dataset), null, { timeout: 60_000 });
      const opened = performance.now() - from, inFlightAtOpen = [...pending].map((id) => ({ ...asked.get(id) }));
      await page.waitForTimeout(3000);
      const all = [...asked.values()], sizes = {}, isBad = ({ error, status }) => Boolean(error) || status >= 400, came = all.filter((one) => one.finished && !isBad(one));
      for (const { size, bytes } of came) { sizes[size] ??= { files: 0, bytes: 0 }; sizes[size].files++; sizes[size].bytes += bytes; }
      const report = path.join(o.out, `files-${window}.json`);
      await fs.writeFile(report, JSON.stringify({ window, opened, inFlightAtOpen, files: all }, null, 2));
      say({ window, opened, asked: all.length, came: sizes, inFlightAtOpen: inFlightAtOpen.length, stillInFlight: pending.size, failed: all.filter(isBad).length,
        last: came.toSorted((a, b) => b.finished - a.finished).slice(0, 3).map(({ file, at, finished }) => ({ file, at, finished })), report });
      if (!came.length || page.problem) throw new Error(page.problem ?? 'no file with pictures came');
    } finally { await page.contextOwner.close(); }
  }
}

async function first(browser, o, imagePage) {
  const page = await open(browser, o), client = await page.contextOwner.newCDPSession(page);
  const shots = [], writes = [], faces = o['without-face'] ?? [];
  try {
    if (faces.length) await page.route((url) => url.href === new URL(o.arg).href, async (route) => {
      const response = await route.fetch();
      let body = await response.text();
      for (const face of faces) {
        const name = new RegExp(`(["']?)${face.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\1\\s*,\\s*`, 'g');
        if (!name.test(body)) throw new Error(`no list of faces in the page has "${face}"`);
        body = body.replace(name, '');
      }
      await route.fulfill({ response, body });
    });
    // Where the words are and how large, whenever that changes: a face that comes late changes both.
    await page.addInitScript(() => {
      window.firstWords = [];
      let before = '';
      (function look() {
        const words = [...document.querySelectorAll('.home-header a, .home-header button, .see :is(.phrase, .watch span, .scroll)')].map((element) => {
          const range = document.createRange();
          range.selectNodeContents(element);
          const { left, top, width, height } = range.getBoundingClientRect();
          return [element.textContent.trim(), ...[left, top, width, height].map((n) => Math.round(n * 10) / 10)];
        });
        const now = JSON.stringify(words);
        if (words.length && now !== before) firstWords.push({ at: performance.now(), words });
        before = now;
        requestAnimationFrame(look);
      })();
    });
    await page.addInitScript(() => {
      window.firstMarks = [];
      new PerformanceObserver((list) => { for (const e of list.getEntries()) firstMarks.push({ paint: e.name, at: e.startTime }); }).observe({ type: 'paint', buffered: true });
      new MutationObserver((all) => { for (const m of all) firstMarks.push({ at: performance.now(), attribute: m.attributeName, value: m.target.getAttribute(m.attributeName) }); }).observe(document, { subtree: true, attributes: true, attributeFilter: ['data-loading', 'data-shown', 'data-lights', 'data-moves'] });
    });
    await giveLine(client, o);
    await client.send('Page.enable');
    // Capture compositor frames before navigation; screenshots begun after load miss first paint.
    client.on('Page.screencastFrame', ({ data, metadata, sessionId }) => {
      const file = `${String(shots.length).padStart(4, '0')}.png`;
      shots.push({ file, timestamp: metadata.timestamp });
      writes.push(fs.writeFile(path.join(o.out, file), Buffer.from(data, 'base64')));
      writes.push(client.send('Page.screencastFrameAck', { sessionId }));
    });
    await client.send('Page.startScreencast', { format: 'png', everyNthFrame: 1 });
    await page.goto(o.arg, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => window.ngxHome?.film?.film && !('loading' in document.documentElement.dataset), null, { timeout: 60_000 });
    await page.waitForTimeout(3000);
    await client.send('Page.stopScreencast'); await Promise.all(writes);
    const state = await page.evaluate(() => ({ origin: performance.timeOrigin, marks: firstMarks, words: firstWords, scrollbar: innerWidth - document.documentElement.clientWidth, width: innerWidth * devicePixelRatio, height: innerHeight * devicePixelRatio }));
    const firstPaint = state.marks.find((m) => m.paint === 'first-paint')?.at;
    if (!state.words.length) throw new Error('no word of the first screen was found: its parts have other names now than this tool looks for (.home-header, .see)');
    if (firstPaint === undefined || page.problem) throw new Error(page.problem ?? 'first paint was not observed');
    const frames = shots.filter((s) => s.timestamp * 1000 >= state.origin + firstPaint - 1);
    if (!frames.length) throw new Error('no first-screen frames captured');
    let previous;
    const rows = [], otherSize = [];
    for (let i = 0; i < frames.length; i++) {
      const shot = frames[i], { file } = shot, data = `data:image/png;base64,${(await fs.readFile(path.join(o.out, file))).toString('base64')}`;
      const size = await imagePage.evaluate(async (src) => { const image = new Image(); image.src = src; await image.decode(); return [image.width, image.height]; }, data);
      if (size[0] !== state.width || size[1] !== state.height) { // one or two while the window gets its size
        otherSize.push(file);
        continue;
      }
      const diff = previous ? await compare(imagePage, previous, data) : null;
      if (diff) delete diff.image;
      rows.push({ file, at: shot.timestamp * 1000 - state.origin, difference: diff }); previous = data;
    }
    if (rows.length < 2 || otherSize.length > 5) throw new Error(`${otherSize.length} of ${frames.length} captures do not have the pixels of the screen; use another Chrome build`);
    const report = { part: 'first', ...state, otherSize, frames: rows };
    await fs.writeFile(path.join(o.out, 'first.json'), JSON.stringify(report, null, 2));
    // Where the words went after the first paint, and the captures that differ most from the one before
    const most = rows.filter(({ difference }) => difference).sort((a, b) => b.difference.mean - a.difference.mean).slice(0, 5);
    say({ firstPaint, scrollbar: state.scrollbar, marks: state.marks, wordsAfterFirstPaint: state.words.filter(({ at }) => at > firstPaint), captures: rows.length,
      most: most.map(({ file, at, difference: { mean, worst } }) => ({ file, at, mean, worst })), report: path.join(o.out, 'first.json') });
  } finally { await page.contextOwner.close(); }
}

/** In the page: says each event, and where the page is then */
function tell() {
  const rows = [], send = () => { if (rows.length) navigator.sendBeacon('/lab-trace', JSON.stringify(rows.splice(0))); };
  const note = (event) => ({ target, isTrusted }) => rows.push({ at: Math.round(performance.now()), event, byPage: isTrusted ? undefined : true, on: target?.id || target?.nodeName, scrollY: Math.round(scrollY * 10) / 10,
    window: [innerWidth, innerHeight], seen: Math.round(visualViewport.height), film: Number(window.ngxHome?.film?.time?.toFixed(2) ?? -1) });
  for (const event of ['scroll', 'resize', 'orientationchange', 'touchstart', 'touchend', 'focusin', 'popstate', 'visibilitychange', 'pageshow', 'pagehide']) addEventListener(event, note(event), { capture: true, passive: true });
  for (const event of ['scroll', 'resize']) visualViewport.addEventListener(event, note(`visualViewport ${event}`));
  addEventListener('pagehide', send);
  setInterval(send, 200);
}

async function trace({ dist }) {
  const files = await serve(dist);
  const server = http.createServer(async (req, res) => {
    if (req.method === 'POST') {
      let body = '';
      for await (const part of req) body += part;
      JSON.parse(body).forEach(say);
      return res.writeHead(204).end();
    }
    const answer = await fetch(files.url + req.url), type = answer.headers.get('content-type'), body = Buffer.from(await answer.arrayBuffer());
    return res.writeHead(answer.status, { 'content-type': type }).end(type.startsWith('text/html') ? body.toString().replace(/<head[^>]*>/, (head) => `${head}<script>(${tell})()</script>`) : body);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  say({ part: 'trace', open: [`http://127.0.0.1:${server.address().port}/`, `http://127.0.0.1:${server.address().port}/ja/`] });
  await once(process, 'SIGINT');
  server.closeAllConnections();
  server.close();
  await files.close();
}

/** Where the pictures and the reports go: to the empty folder of --out, or to the next one that is not there yet */
async function folderFor({ out, part }) {
  if (out) {
    await fs.mkdir(out, { recursive: true });
    if ((await fs.readdir(out)).length) throw new Error('--out must be empty; keep each comparison in its own directory');
    return out;
  }
  for (let n = 1; ; n++) {
    const next = path.join(SITE, 'build-screenshots/home-lab', `${part}-${n}`);
    if (await fs.mkdir(next, { recursive: true })) return next; // It says what it has made, and nothing when all was there.
  }
}

async function main(args) {
  const o = options(args);
  if (o.help) return console.log(HELP);
  if (o.part === 'trace') return trace(o);
  const servers = []; let browser;
  try {
    const { chromium } = await import('playwright');
    const flags = process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu'];
    if (o.part === 'pace' && !o.screen) flags.push('--disable-gpu-vsync', '--disable-frame-rate-limit');
    // On most computers a scrollbar takes its place from the page. A browser without a window hides it, and what it does.
    const hasBar = o.part === 'first' && !o.view.isMobile;
    if (hasBar) flags.push('--disable-features=OverlayScrollbar');
    try { browser = await chromium.launch({ channel: o.channel === 'chrome' ? 'chrome' : undefined, headless: !o.screen, args: flags, ignoreDefaultArgs: hasBar ? ['--hide-scrollbars'] : [] }); }
    catch { throw unavailable('Chrome/Chromium could not start. Install Chrome or run npx playwright install chromium in site/ and use --channel chromium. A graphics processor and permission to launch the browser are required.'); }
    say({ part: o.part, browser: browser.version(), window: o.screen ? 'physical screen' : o.window, rate: o.rate, held: o.held });
    if (['same', 'where', 'files', 'first'].includes(o.part)) o.out = await folderFor(o);
    const imagePage = await browser.newPage();
    await imagePage.addScriptTag({ content: `window.labDifference = ${difference.toString()};` });
    if (o.part === 'files') return await files(browser, o);
    if (o.part === 'first') return await first(browser, o, imagePage);
    const builds = [];
    for (const [name, dist] of [['dist', o.dist], ['other', o.other]]) if (dist) {
      await fs.access(path.join(dist, 'index.html'));
      const server = await serve(dist); servers.push(server); builds.push({ name, url: `${server.url}/` });
    }
    if (o.part === 'same') {
      const pages = []; let worst;
      try {
        for (const build of builds) pages.push(await open(browser, o, build.url));
        const rows = [];
        for (const at of o.at) {
          const a = await picture(pages[0], at), b = await picture(pages[1], at, a.input);
          const diff = await compare(imagePage, a.data, b.data), stem = `${at[0]}-${at[1]}`;
          for (const [name, data] of [['before', a.data], ['after', b.data], ['worst', diff.image]]) await fs.writeFile(path.join(o.out, `${stem}-${name}.png`), png(data));
          if (!worst || diff.worst.mean > worst.mean) worst = { mean: diff.worst.mean, data: diff.image, at };
          delete diff.image; const row = { input: a.input, ...diff }; rows.push(row); say(row);
        }
        await fs.writeFile(path.join(o.out, 'worst.png'), png(worst.data));
        await fs.writeFile(path.join(o.out, 'same.json'), JSON.stringify({ worstAt: worst.at, rows }, null, 2));
      } finally { for (const page of pages) await page.contextOwner.close(); }
      return;
    }
    const inputs = new Map();
    for (const build of builds) for (const variant of o.part === 'cost' ? [{ name: 'base', cuts: [] }, ...o.variants] : [o.mark ?? { name: 'base', cuts: [] }]) {
      const page = await open(browser, o, build.url, variant.cuts);
      try {
        if (o.part === 'cost') for (const at of o.at) {
          const key = at.join(':'), got = await cost(page, at, inputs.get(key));
          inputs.set(key, got.input);
          say({ build: build.name, variant: variant.name, ...got, ms: Object.fromEntries(Object.entries(got.samples).map(([k, v]) => [k, stats(v)])) });
        }
        else if (o.part === 'where') for (const at of o.at) {
          const { image, ...got } = await where(page, at), file = path.join(o.out, `${variant.name}-${at[0]}-${at[1]}.png`);
          await fs.writeFile(file, png(image));
          say({ ...got, image: file });
        }
        else {
          const got = await run(page, o.part === 'seconds'), about = { elapsed: got.elapsed, window: got.window, canvas: got.size };
          if (page.problem) throw new Error(page.problem);
          if (o.part === 'seconds') { // It counts, and that takes time: the gaps of its frames say nothing.
            if (!got.rows.some(({ lights }) => lights.uCount && lights.uDirect) || !got.rows.some(({ pictures }) => pictures)) throw new Error('no light or no new picture was seen: the page gives them to the processor in another way than this tool looks for (uCount, uDirect, texImage2D)');
            say(about);
            for (const { gaps, ...row } of got.rows) say({ ...row, frames: gaps.length });
            continue;
          }
          const gaps = got.rows.flatMap((r) => r.gaps), rate = o.rate ?? (o.screen ? 1000 / quantile(gaps, 0.5) : 120), threshold = 1000 / rate * (o.screen ? 1.5 : 1), over = (all) => all.filter((n) => n > threshold).length;
          say({ ...about, frames: gaps.length, ...stats(gaps), over: over(gaps), longest: Math.max(...gaps), rate, threshold, mode: o.screen ? 'screen' : 'free' });
          for (const { second, time, gaps: all } of got.rows) say({ second, time, frames: all.length, ...stats(all), over: over(all) });
        }
        if (page.problem) throw new Error(page.problem);
      } finally { await page.contextOwner.close(); }
    }
  } finally {
    await Promise.allSettled([browser?.close(), ...servers.map((server) => server.close())]);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => { console.error(`home-lab: ${error.message}`); process.exitCode = error.code === 77 ? 77 : 1; });
}
