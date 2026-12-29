// With #measure at the end of the address, the page finds out by itself what holds its frames up on this device. All files
// come first, so that the line has no part in it. Then the page goes on by itself several times, and each time one thing is
// left out: where the late frames go, that was it. It takes about four minutes, and a screenshot of the table says it all.
// Nothing of it is sent, and no other reader loads this file.
import { play } from './film/plan.js';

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
window.VideoDecoder = class extends VideoDecoder {
  constructor({ output, error }) { super({ output: timed('decoded', output), error }); }
};

async function measure() {
  tell(say('準備しています', 'getting ready'));
  while (!window.ngxHome.film?.film || 'loading' in document.documentElement.dataset) await sleep(100); // The first screen loads them itself.
  const player = window.ngxHome.film, { reel, screen } = player.film, { seek, get } = reel, { show, ease, resize } = screen;
  navigator.wakeLock?.request('screen').catch(() => {}); // or a phone goes dark meanwhile
  const from = performance.now(), before = player.taken;
  // In the largest size, however long it takes: nothing may come while it measures.
  const all = { patient: Infinity, longest: 120_000 };
  await reel.bringAll(Infinity, (share) => tell(say(`全部読み込んでいます ${Math.round(100 * share)}%`, `loading all of it: ${Math.round(100 * share)}%`)), all);
  const took = (performance.now() - from) / 1000, bytes = (player.taken - before) / 1e6, name = /(CriOS|FxiOS|EdgiOS|Version|Chrome|Firefox)\/(\d+)/.exec(navigator.userAgent);
  Object.assign(screen, { show: timed('show', show), resize: timed('resize', resize) });
  reel.seek = timed('seek', seek);

  /** The page goes on by itself from one second of its timetable to the end. Gives its frames: { gap, busy, spent, time }. */
  async function run(first, leaveOut) {
    player.goTo(play.at(first));
    await sleep(2500);
    const back = leaveOut?.(), all = [], done = new MessageChannel();
    done.port1.onmessage = ({ data }) => { // The page and the browser have done their part of the frame.
      Object.assign(all[data.n], { busy: performance.now() - data.now, spent });
      spent = {};
    };
    player.toggle();
    await new Promise((after) => {
      let last = 0;
      (function look(now) {
        if (last && !player.isRunning) return after();
        if (now) {
          all.push({ gap: last ? now - last : 0, time: player.time, busy: 0, spent: {} });
          done.port2.postMessage({ n: all.length - 1, now });
        }
        last = now ?? 0;
        ownFrame(look);
      })();
    });
    back?.();
    await sleep(300);
    return all.slice(2, -2);
  }
  const allPixels = (share, what) => () => {
    window.ngxFilmAnyway = 1; // However late the device is, it goes on with these pixels.
    ease.call(screen, share);
    const back = what?.();
    return () => {
      delete window.ngxFilmAnyway;
      back?.();
    };
  };
  const RUNS = [
    [say('いまのまま1', 'as it is, 1'), 0],
    [say('画素を減らさない', 'all pixels'), 20, allPixels(1)],
    [say('絵を替えない', 'same pictures'), 20, allPixels(1, () => {
      const here = Math.floor(reel.placeOf(player.time)), still = [get(here), get(here + 1) ?? get(here)], own = reel.seek;
      Object.assign(reel, { seek: () => {}, get: (i) => still[i % 2] });
      return () => Object.assign(reel, { seek: own, get });
    })],
    [say('送らずに再生', 'no scrolling'), 20, allPixels(1, () => {
      const own = window.scrollTo;
      window.scrollTo = () => {};
      return () => { window.scrollTo = own; };
    })],
    [say('文字なし', 'no words'), 20, allPixels(1, () => {
      const style = document.createElement('style');
      style.textContent = '.part, .rounds, .home-header, .shade { display: none !important; }';
      document.head.append(style);
      return () => style.remove();
    })],
    [say('画素を0.7倍', '0.7 of the pixels'), 20, allPixels(0.7)],
    [say('機械を描かない', 'machine not drawn'), 20, allPixels(1, () => {
      const own = screen.show;
      screen.show = () => {};
      return () => { screen.show = own; };
    })],
    [say('いまのまま2', 'as it is, 2'), 0],
  ];
  const middle = (some) => some.toSorted((a, b) => a - b)[some.length >> 1] ?? 0, longest = (some) => Math.round(Math.max(0, ...some)), heavy = [];
  for (const [n, [what, first, leaveOut]] of RUNS.entries()) {
    tell(say(`${n + 1}/${RUNS.length} ${what}: 触らずに待ってください`, `${n + 1}/${RUNS.length} ${what}: please wait, and do not touch it`));
    const all = await run(first, leaveOut), usual = middle(all.map(({ gap }) => gap)), isLate = ({ gap }) => gap > 1.5 * usual;
    if (!n) {
      lines.push(`${name?.[1] ?? ''} ${name?.[2] ?? ''}, ${innerWidth} x ${innerHeight} x ${devicePixelRatio}, ${Math.round(1000 / usual)}Hz`, say(`読み込み ${took.toFixed(1)}秒 ${bytes.toFixed(1)}MB ${Math.round((8 * bytes) / took)}Mbps`, `loaded in ${took.toFixed(1)}s ${bytes.toFixed(1)}MB ${Math.round((8 * bytes) / took)}Mbit/s`));
      lines.push('', say('20秒から後の 遅れたコマ/全部, 最長 | 1コマの処理, 最長', 'from 20 s on: late/all, longest | work for a frame, longest'));
    }
    const half = all.filter(({ time }) => time >= play.at(20));
    lines.push(`${what}: ${half.filter(isLate).length}/${half.length}, ${longest(half.map(({ gap }) => gap))}ms | ${Math.round(middle(half.map(({ busy }) => busy)))}, ${longest(half.map(({ busy }) => busy))}ms`);
    if (first) continue;
    const early = all.filter(({ time }) => time < play.at(20));
    lines.push(say(`  前半 ${early.filter(isLate).length}/${early.length}, ${longest(early.map(({ gap }) => gap))}ms`, `  before: ${early.filter(isLate).length}/${early.length}, ${longest(early.map(({ gap }) => gap))}ms`));
    // What the longest frames were for. What `frame` does not have of it is for the browser: the layout, the paint, the graphics.
    heavy.push(what, ...all.map((one, i) => ({ ...one, gap: Math.max(one.gap, all[i + 1]?.gap ?? 0) })).sort((a, b) => b.gap - a.gap).slice(0, 5).map(({ gap, busy, time, spent: own }) => {
      const parts = Object.entries(own).filter(([part, ms]) => part !== 'frame' && ms > 2).sort(([, a], [, b]) => b - a).slice(0, 4).map(([part, ms]) => `${part} ${Math.round(ms)}`).join(' ');
      return ` ${time.toFixed(1)}: ${Math.round(gap)}ms, ${say('処理', 'work')} ${Math.round(busy)} (${Math.round(own.frame ?? 0)}) ${parts}`;
    }));
  }
  lines.push('', say('長くかかったコマ (場面: 間隔, 処理, 内訳)', 'the longest ones (scene: gap, work, parts)'), ...heavy, '', say('おわり。この画面を写して送ってください', 'Done. Please send a screenshot of this'));
  tell();
  box.dataset.done = '';
}
measure().catch((error) => tell(`${error.name}: ${error.message}`));
