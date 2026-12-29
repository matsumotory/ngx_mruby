// With #gauge at the end of the address, a corner of the window says what this device does with the page: the pixels of
// the screen and those that are drawn, how evenly the frames come, how much has been loaded, and when the first screen
// was there. A screenshot of it says in a report what one cannot see from outside (CONTRIBUTING.md). Nothing of it is
// sent, and no other reader loads this file.
const { film } = window.ngxHome, box = document.createElement('pre'), isJapanese = document.documentElement.lang === 'ja';
const words = isJapanese
  ? { browser: 'ブラウザ', screen: '画面', window: '窓', canvas: '描く画素', picture: '絵', frames: '毎秒のコマ', late: '遅れたコマ', missing: '間に合わない絵', fine: '細かい絵', busy: '1コマの処理', gpu: 'GPUの処理', slowest: '遅い場面', upload: '絵を送る', heaviest: '最長のコマ', work: '6枚を解く', loaded: '読んだ量', paint: '最初の表示', photograph: '写真', first: '最初の絵のファイル', ready: '動く準備' }
  : { browser: 'browser', screen: 'screen', window: 'window', canvas: 'drawn', picture: 'picture', frames: 'frames a second', late: 'late frames', missing: 'late pictures', fine: 'fine pictures', busy: 'for one frame', gpu: 'for its graphics', slowest: 'slowest scenes', upload: 'for an upload', heaviest: 'longest frame', work: 'for 6 pictures', loaded: 'loaded', paint: 'first paint', photograph: 'photograph', first: 'first file', ready: 'ready' };
box.style.cssText = 'position: fixed; z-index: 100; left: 8px; top: 72px; margin: 0; padding: 8px; font: 12px/1.5 var(--font-mono); color: var(--color-text-primary); background: color-mix(in srgb, var(--color-bg-primary) 80%, transparent); pointer-events: none; white-space: pre-wrap; overflow-wrap: anywhere; max-width: calc(100vw - 32px);';
box.setAttribute('aria-hidden', 'true');
document.body.append(box);

// "Safari 26.1, iPhone": the browser and the device, as the browser names them. Most of them name others as well.
const { userAgent } = navigator, partOf = (name) => new RegExp(`${name}/([\\d.]+)`).exec(userAgent)?.[1];
const names = { EdgiOS: 'Edge', EdgA: 'Edge', Edg: 'Edge', OPR: 'Opera', SamsungBrowser: 'Samsung Internet', CriOS: 'Chrome', FxiOS: 'Firefox', Firefox: 'Firefox', Chrome: 'Chrome', Version: 'Safari' };
const own = Object.keys(names).find(partOf), browser = `${names[own] ?? '-'} ${partOf(own) ?? ''}, ${/\(([^;)]*)/.exec(userAgent)?.[1] ?? '-'}`;

const PICTURE = /-(small|full|fine)-\d+\./, OWN = /-(small|full|fine)-\d+\.|-machine\./; // the names of the files with pictures, and of all whose bytes the film counts itself
const files = () => performance.getEntriesByType('resource'), whenCame = (pattern) => files().find(({ name }) => pattern.test(name))?.responseEnd;
const gaps = [], times = {}, seconds = (ms) => (ms === undefined ? '-' : `${(ms / 1000).toFixed(2)} s`);
let last = 0, shownAt = 0, before = 0;
// Of the frames in which something moves: all of them, those that came more than 25 ms after the one before, the longest
// time to one, those without the picture of the moment, those with a fine one, and what the page itself needed for each
let moved = 0, late = 0, longest = 0, missing = 0, fine = 0;
const busy = [], after = new MessageChannel(); // what is sent in a frame arrives when the page has done its part of it
let heaviest = '-'; // what the longest of these frames has given to the graphics processor
after.port1.onmessage = ({ data }) => {
  const took = performance.now() - data;
  if (took > Math.max(0, ...busy)) heaviest = given.join(' + ') || '-';
  busy.push(took);
  if (busy.length % 8 === 0) time(document.querySelector('.screen').getContext('webgl2'));
};
// How long the graphics processor goes on with a frame when the page has done its part of it: until a fence says that it is
// ready. It is asked for one frame in eight, because it takes some time to ask.
const gpu = [];
function time(gl) {
  if (!gl || gl.isContextLost()) return;
  const from = performance.now(), fence = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0), again = new MessageChannel();
  gl.flush();
  again.port1.onmessage = () => {
    const took = performance.now() - from, isReady = gl.getSyncParameter(fence, gl.SYNC_STATUS) === gl.SIGNALED;
    if (!isReady && took < 200) return again.port2.postMessage(0);
    gpu.push(took);
    gl.deleteSync(fence);
  };
  again.port2.postMessage(0);
}
// The frames of each part of the way, five long in the time of the film, and the ms that they have taken
const scenes = new Map();
// The pictures of the film, with the ms for each
const uploads = [], { prototype } = window.WebGL2RenderingContext ?? { prototype: {} }, { texImage2D } = prototype;
let given = [];
prototype.texImage2D = function (...all) {
  const from = performance.now();
  texImage2D.apply(this, all);
  if (all.at(-1)?.constructor.name !== 'VideoFrame') return;
  uploads.push(performance.now() - from);
  given.push(`${isJapanese ? '絵' : 'picture'} ${Math.round(uploads.at(-1))}`);
};
// No frame comes while the page is not seen, and none of them is late.
document.addEventListener('visibilitychange', () => { last = 0; });
function look(now) {
  if (last) {
    gaps.push(now - last);
    if (gaps.length > 120) gaps.shift();
  }
  const player = window.ngxHome.film ?? film;
  // What was there before this file came is known from the time at which its own file came.
  if (document.querySelector('.photo').dataset.came) times.photograph ??= whenCame(/\/see-/) ?? now;
  if (player && player.shown !== 'near') times.ready ??= last ? now : whenCame(PICTURE) ?? now;
  if (player && player.time !== before) {
    moved++;
    after.port2.postMessage(now);
    given = [];
    if (last) longest = Math.max(longest, now - last);
    if (last && now - last < 200) {
      const place = Math.floor(player.time / 5) * 5, [count, ms] = scenes.get(place) ?? [0, 0];
      scenes.set(place, [count + 1, ms + now - last]);
    }
    if (last && now - last > 25) late++;
    if (player.shown === 'near') missing++;
    if (player.shown === 'fine') fine++;
    before = player.time;
  }
  last = now;
  if (now - shownAt > 500) {
    shownAt = now;
    const canvas = document.querySelector('.screen'), all = gaps.reduce((a, b) => a + b, 0);
    box.textContent = Object.entries({
      browser,
      screen: `${Math.round(screen.width * devicePixelRatio)} x ${Math.round(screen.height * devicePixelRatio)}`,
      window: `${innerWidth} x ${innerHeight} x ${devicePixelRatio}`,
      canvas: `${canvas.width} x ${canvas.height}`,
      // Or why nothing moves (page.js). A window that is too low for the way has the parts for as long as it is (head.js).
      picture: window.ngxHome.reason ?? ('film' in document.documentElement.dataset ? `${player?.shown ?? '-'} ${player ? player.time.toFixed(1) : ''}` : 'the window is not high enough'),
      frames: `${Math.round((1000 * gaps.length) / Math.max(1, all))}`,
      late: `${late} / ${moved}, ${Math.round(longest)} ms`,
      missing: `${Math.round((100 * missing) / Math.max(1, moved))} %`,
      fine: `${Math.round((100 * fine) / Math.max(1, moved))} %`,
      busy: `${Math.round(busy.toSorted((a, b) => a - b)[busy.length >> 1] ?? 0)} ms, ${Math.round(Math.max(0, ...busy))} ms`,
      gpu: `${Math.round(gpu.toSorted((a, b) => a - b)[gpu.length >> 1] ?? 0)} ms, ${Math.round(Math.max(0, ...gpu))} ms`,
      // Where they are in the time of the film, and how many frames a second they have
      slowest: [...scenes].filter(([, [count]]) => count > 20).map(([place, [count, ms]]) => [place, 1000 * count / ms]).sort(([, a], [, b]) => a - b).slice(0, 4).map(([place, rate]) => `${place}: ${Math.round(rate)}`).join(', ') || '-',
      upload: `${Math.round(uploads.toSorted((a, b) => a - b)[uploads.length >> 1] ?? 0)} ms, ${Math.round(Math.max(0, ...uploads))} ms`,
      heaviest,
      work: Object.entries(player?.work ?? {}).map(([size, ms]) => `${['', 'small', 'full', 'fine'][size]} ${Math.round(ms)} ms`).join(', ') || '-',
      loaded: `${((files().filter(({ name }) => !OWN.test(name)).reduce((sum, { transferSize }) => sum + transferSize, 0) + (player?.taken ?? 0)) / 1e6).toFixed(1)} MB, ${files().length}`,
      paint: seconds(performance.getEntriesByName('first-contentful-paint')[0]?.startTime),
      photograph: seconds(times.photograph),
      first: (({ startTime, responseEnd } = {}) => `${seconds(startTime)} - ${seconds(responseEnd)}`)(files().find(({ name }) => PICTURE.test(name))),
      ready: seconds(times.ready),
    }).map(([name, value]) => `${words[name]}  ${value}`).join('\n');
  }
  requestAnimationFrame(look);
}
requestAnimationFrame(look);
