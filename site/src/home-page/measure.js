// With #measure at the end of the address, the page finds out by itself how even its frames are on this device. All files
// come first, so that the line has no part in it. Then the page goes on by itself from its start to its end, three times,
// because no two runs are the same. The table has the late frames of each second, and what the longest ones were for. It
// takes about two minutes, and a screenshot says it all. Nothing of it is sent, and no other reader loads this file.
//
// To find out what it is that holds frames up, look at what is drawn from the first late second on, or add runs that leave
// one thing out each. An iPhone 17 Pro was late from the 19th second on, where eight lights are there at once (screen.js).
const isJapanese = document.documentElement.lang === 'ja', say = (ja, en) => (isJapanese ? ja : en), box = document.createElement('pre');
box.id = 'measure';
box.style.cssText = 'position: fixed; z-index: 100; left: 8px; right: 8px; top: 72px; margin: 0; padding: 8px; font: 11px/1.55 var(--font-mono); color: var(--color-text-primary); background: color-mix(in srgb, var(--color-bg-primary) 88%, transparent); pointer-events: none; white-space: pre-wrap; overflow-wrap: anywhere;';
document.body.append(box);
const lines = [], tell = (now = '') => { box.textContent = [...lines, now].join('\n'); };
const sleep = (ms) => new Promise((after) => { setTimeout(after, ms); });

// Where the time of a frame goes, by name. `frame` is all that the page does for it before the browser lays it out.
let spent = {};
const timed = (name, call) => function (...all) {
  const from = performance.now();
  try {
    return call.apply(this, all);
  } finally {
    spent[name] = (spent[name] ?? 0) + performance.now() - from;
  }
};
const ownFrame = window.requestAnimationFrame.bind(window), ownScroll = window.scrollTo.bind(window), { prototype } = WebGL2RenderingContext;
window.requestAnimationFrame = (call) => ownFrame(timed('frame', call));
window.scrollTo = timed('scroll', ownScroll);
for (const name of ['texImage2D', 'getSyncParameter', 'fenceSync', 'drawArrays', 'drawElements', 'drawArraysInstanced', 'texSubImage2D', 'clear']) if (prototype[name]) prototype[name] = timed(name, prototype[name]);
const { texImage2D } = prototype;
prototype.texImage2D = function (...all) {
  if (all.at(-1) instanceof VideoFrame) spent.pictures = (spent.pictures ?? 0) + 1;
  return texImage2D.apply(this, all);
};
window.VideoDecoder = class extends VideoDecoder {
  constructor({ output, error }) { super({ output: timed('decoded', output), error }); }
};

const RUNS = 3;

async function measure() {
  tell(say('準備しています', 'getting ready'));
  while (!window.ngxHome.film?.film || 'loading' in document.documentElement.dataset) await sleep(100); // The first screen loads them itself.
  const player = window.ngxHome.film, { reel, screen } = player.film, { seek } = reel, { show, ease, resize } = screen;
  // In the largest size, however long it takes: nothing may come while it measures.
  const all = { patient: Infinity, longest: 120_000 };
  await reel.bringAll(Infinity, (share) => tell(say(`全部読み込んでいます ${Math.round(100 * share)}%`, `loading all of it: ${Math.round(100 * share)}%`)), all);
  // A phone goes dark meanwhile, unless the page may keep the screen on, and Safari lets it do that only after a touch.
  const cover = document.createElement('button');
  cover.style.cssText = 'position: fixed; z-index: 99; inset: 0; width: 100%; height: 100%; opacity: 0;';
  cover.setAttribute('aria-label', say('測り始める', 'Begin'));
  document.body.append(cover);
  tell(say('画面に1回触れると始まります\nそのあと約2分、触らずに待ってください', 'Touch the screen once to begin.\nThen please wait for two minutes.'));
  await new Promise((after) => { cover.addEventListener('click', after, { once: true }); });
  cover.remove();
  const light = navigator.wakeLock?.request('screen').catch(() => null);

  const name = /(CriOS|FxiOS|EdgiOS|Version|Chrome|Firefox)\/(\d+)/.exec(navigator.userAgent);
  Object.assign(screen, { show: timed('show', show), resize: timed('resize', resize) });
  reel.seek = timed('seek', seek);
  let changes = 0, last = 1; // of the number of pixels
  screen.ease = (to) => { if (to !== last) changes++; last = to; ease.call(screen, to); };

  /** The page goes on by itself from its start to its end. Gives its frames: { at, gap, busy, spent, time }. */
  async function run() {
    player.goTo(0);
    await sleep(2500);
    changes = 0;
    const all = [], done = new MessageChannel();
    done.port1.onmessage = ({ data }) => { // The page and the browser have done their part of the frame.
      Object.assign(all[data.n], { busy: performance.now() - data.now, spent });
      spent = {};
    };
    player.toggle();
    await new Promise((after) => {
      let last = 0, first = 0;
      (function look(now) {
        if (last && !player.isRunning) return after();
        if (now) {
          first ||= now;
          all.push({ at: (now - first) / 1000, gap: last ? now - last : 0, time: player.time, busy: 0, spent: {} });
          done.port2.postMessage({ n: all.length - 1, now });
        }
        last = now ?? 0;
        ownFrame(look);
      })();
    });
    await sleep(300);
    return all.slice(2, -2);
  }
  const middle = (some) => some.toSorted((a, b) => a - b)[some.length >> 1] ?? 0, longest = (some) => Math.round(Math.max(0, ...some)), frames = [];
  let usual = 0;
  const isLate = ({ gap }) => gap > 1.5 * usual;
  /** The late frames of each second, as one sign each. A device that stands still for long takes more than the seconds of the timetable. */
  const strip = (all) => Array.from({ length: Math.ceil(all.at(-1)?.at ?? 0) }, (_, second) => { const late = all.filter((one) => isLate(one) && Math.floor(one.at) === second).length; return late > 9 ? '+' : late || '.'; }).join('');
  /** The usual work of a frame in ms, in the first half of a run and in the second one: a device that has got warm needs longer. */
  const works = (all) => [[0, 0.5], [0.5, 1]].map(([from, to]) => middle(all.slice(from * all.length, to * all.length).map(({ busy }) => busy)).toFixed(1)).join('→');
  for (let n = 1; n <= RUNS; n++) {
    tell(say(`${n}/${RUNS} 触らずに待ってください`, `${n}/${RUNS} Please wait, and do not touch the screen.`));
    const all = await run(), gaps = all.map(({ gap }) => gap);
    if (!usual) {
      usual = middle(gaps);
      lines.push(`${name?.[1] ?? ''} ${name?.[2] ?? ''}, ${innerWidth} x ${innerHeight} x ${devicePixelRatio}, ${Math.round(1000 / usual)}Hz`, say(`絵 ${(player.taken / 1e6).toFixed(1)}MB、全部読み込み済み`, `pictures ${(player.taken / 1e6).toFixed(1)} MB, all loaded`), '');
      lines.push(say('1秒ごとの遅れたコマ (.は0、+は10以上)', 'late frames of each second (. is 0, + is 10 or more)'), Array.from({ length: Math.ceil((all.at(-1)?.at ?? 0) / 10) }, (_, i) => String(10 * i).padEnd(10)).join(''));
    }
    const late = all.filter(isLate).length;
    lines.push(strip(all), say(` 遅れたコマ ${late}/${all.length}, 最長 ${longest(gaps)}ms, 画素の変更 ${changes}回, 処理 ${works(all)}`, ` late ${late}/${all.length}, longest ${longest(gaps)} ms, the number of pixels changed ${changes} times, work ${works(all)}`));
    // A frame that takes long makes the one after it late.
    frames.push(...all.map((one, i) => ({ ...one, gap: Math.max(one.gap, all[i + 1]?.gap ?? 0) })));
  }
  // What `frame` does not have of the work is for the browser.
  lines.push('', say('長かったコマ: 秒 (場面) 長さ | 処理 (ページの分) 渡した絵', 'longest frames: s (scene) length | work (of the page), new pictures'), ...frames.sort((a, b) => b.gap - a.gap).slice(0, 6).map(({ gap, busy, at, time, spent: own }) => {
    const parts = Object.entries(own).filter(([part, ms]) => !['frame', 'pictures'].includes(part) && ms > 2).sort(([, a], [, b]) => b - a).slice(0, 3).map(([part, ms]) => `${part} ${Math.round(ms)}`).join(' ');
    return ` ${at.toFixed(1)} (${time.toFixed(1)}) ${Math.round(gap)}ms | ${Math.round(busy)} (${Math.round(own.frame ?? 0)}) ${own.pictures ?? 0}${say('枚', ' pictures')} ${parts}`;
  }));
  lines.push('', say('おわり。この画面を写して送ってください', 'Done. Please send a screenshot of this'));
  tell();
  box.dataset.done = '';
  player.goTo(0); // Whoever loads the page again measures from the first screen on.
  (await light)?.release();
}
measure().catch((error) => tell(`${error.name}: ${error.message}`));
