// With #measure at the end of the address, the page finds out by itself what holds its frames up on this device. All files
// come first, so that the line has no part in it. Then the page goes on by itself, once as it is, and then in the ways that
// are to be compared, in turns. It takes about four minutes, and a screenshot of the table says it all. Nothing of it is
// sent, and no other reader loads this file.
//
// The first question was what it is that holds the frames up. Each run left one thing out: other pictures, the words, the
// scroll position, the pixels or the machine. An iPhone 17 Pro had no late frames without other pictures, without the
// machine or with 0.7 of the pixels, and as many as before without the words.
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
  const player = window.ngxHome.film, { reel, screen } = player.film, { seek } = reel, { show, ease, resize } = screen;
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
  /** All pixels, however late the device is, and `what` besides */
  const allPixels = (what) => () => {
    window.ngxFilmAnyway = 1;
    ease.call(screen, 1);
    const back = what?.();
    return () => {
      delete window.ngxFilmAnyway;
      back?.();
    };
  };
  // Three ways to give the pictures to the graphics processor, in turns: a phone gets warm, and no two runs are the same.
  const WAYS = [
    // It is asked for each picture whether it has read it. Safari waits for the answer.
    [say('毎回たずねる (前)', 'asking (before)'), () => {
      const { take } = screen, { seek: go } = reel, gl = document.querySelector('.screen').getContext('webgl2'), asked = [];
      screen.take = (...all) => { take.apply(screen, all); asked.push(gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0)); };
      reel.seek = (...all) => {
        for (let n = asked.length - 1; n >= 0; n--) if (gl.getSyncParameter(asked[n], gl.SYNC_STATUS) === gl.SIGNALED) gl.deleteSync(asked.splice(n, 1)[0]);
        go(...all);
      };
      return () => {
        Object.assign(screen, { take });
        reel.seek = go;
        for (const fence of asked) gl.deleteSync(fence);
      };
    }],
    [say('たずねない (今)', 'not asking (now)')],
    [say('速い所は1枚おき', 'every other one'), () => {
      reel.isSparing = true;
      return () => { reel.isSparing = false; };
    }],
  ];
  const middle = (some) => some.toSorted((a, b) => a - b)[some.length >> 1] ?? 0, longest = (some) => Math.round(Math.max(0, ...some)), wait = (n, what) => tell(say(`${n}/${3 * WAYS.length + 1} ${what}: 触らずに待ってください`, `${n}/${3 * WAYS.length + 1} ${what}: please wait, and do not touch it`));
  // As it is, the whole way, and what its longest frames were for. What `frame` does not have of it is for the browser.
  let changes = 0, last = 1;
  screen.ease = (to) => { if (to !== last) changes++; last = to; ease.call(screen, to); };
  wait(1, say('いまのまま', 'as it is'));
  const whole = await run(0), usual = middle(whole.map(({ gap }) => gap)), isLate = ({ gap }) => gap > 1.5 * usual;
  screen.ease = ease;
  const heavy = whole.map((one, i) => ({ ...one, gap: Math.max(one.gap, whole[i + 1]?.gap ?? 0) })).sort((a, b) => b.gap - a.gap).slice(0, 5).map(({ gap, busy, time, spent: own }) => {
    const parts = Object.entries(own).filter(([part, ms]) => part !== 'frame' && ms > 2).sort(([, a], [, b]) => b - a).slice(0, 4).map(([part, ms]) => `${part} ${Math.round(ms)}`).join(' ');
    return ` ${time.toFixed(1)}: ${Math.round(gap)}ms, ${say('処理', 'work')} ${Math.round(busy)} (${Math.round(own.frame ?? 0)}) ${parts}`;
  });
  lines.push(`${name?.[1] ?? ''} ${name?.[2] ?? ''}, ${innerWidth} x ${innerHeight} x ${devicePixelRatio}, ${Math.round(1000 / usual)}Hz`, say(`読み込み ${took.toFixed(1)}秒 ${bytes.toFixed(1)}MB ${Math.round((8 * bytes) / took)}Mbps`, `loaded in ${took.toFixed(1)}s ${bytes.toFixed(1)}MB ${Math.round((8 * bytes) / took)}Mbit/s`), '');
  lines.push(say('いまのまま、40秒', 'as it is, 40 s'), say(` 遅れたコマ ${whole.filter(isLate).length}/${whole.length}, 最長 ${longest(whole.map(({ gap }) => gap))}ms, 画素の変更 ${changes}回`, ` late ${whole.filter(isLate).length}/${whole.length}, longest ${longest(whole.map(({ gap }) => gap))}ms, changes of the pixels ${changes}`), ...heavy, '');
  // Then the ways, three times each
  const got = WAYS.map(() => []), rows = () => WAYS.flatMap(([what], n) => (got[n].length ? [`${what}:`, ` ${got[n].map(({ late }) => late).join(', ')} / ${got[n][0].all}, ${longest(got[n].map(({ most }) => most))}ms | ${Math.round(middle(got[n].map(({ busy }) => busy)))}, ${longest(got[n].map(({ heaviest }) => heaviest))}ms`] : []));
  lines.push(say('比べる: 遅れたコマ (3回) / 全部, 最長 | 1コマの処理, 最長', 'to compare: late (three runs) / all, longest | work for a frame, longest'));
  const head = lines.length;
  for (let n = 0; n < 3 * WAYS.length; n++) {
    const [what, how] = WAYS[n % WAYS.length];
    wait(n + 2, what);
    const all = await run(20, allPixels(how));
    got[n % WAYS.length].push({ late: all.filter(isLate).length, all: all.length, most: longest(all.map(({ gap }) => gap)), busy: middle(all.map(({ busy }) => busy)), heaviest: longest(all.map(({ busy }) => busy)) });
    lines.splice(head, Infinity, ...rows());
  }
  lines.push('', say('おわり。この画面を写して送ってください', 'Done. Please send a screenshot of this'));
  tell();
  box.dataset.done = '';
}
measure().catch((error) => tell(`${error.name}: ${error.message}`));
