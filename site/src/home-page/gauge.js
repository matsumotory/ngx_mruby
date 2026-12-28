// With #gauge at the end of the address, a corner of the window says what this device does with the page: the pixels of
// the screen and those that are drawn, how evenly the frames come, how much has been loaded, and when the first screen
// was there. No other reader loads this file.
const { film } = window.ngxHome, box = document.createElement('pre'), isJapanese = document.documentElement.lang === 'ja';
const words = isJapanese
  ? { screen: '画面', window: '窓', canvas: '描く画素', picture: '絵', frames: '毎秒のコマ', longest: '最長の間', loaded: '読んだ量', paint: '最初の表示', photograph: '写真', ready: '動く準備' }
  : { screen: 'screen', window: 'window', canvas: 'drawn', picture: 'picture', frames: 'frames a second', longest: 'longest gap', loaded: 'loaded', paint: 'first paint', photograph: 'photograph', ready: 'ready' };
box.style.cssText = 'position: fixed; z-index: 100; left: 8px; top: 72px; margin: 0; padding: 8px; font: 12px/1.5 var(--font-mono); color: var(--color-text-primary); background: color-mix(in srgb, var(--color-bg-primary) 80%, transparent); pointer-events: none; white-space: pre;';
box.setAttribute('aria-hidden', 'true');
document.body.append(box);

const gaps = [], times = {}, seconds = (ms) => (ms === undefined ? '-' : `${(ms / 1000).toFixed(2)} s`);
let last = 0, shownAt = 0;
function look(now) {
  if (last) gaps.push(now - last);
  if (gaps.length > 120) gaps.shift();
  last = now;
  const player = window.ngxHome.film ?? film;
  if (document.querySelector('.photo').dataset.came) times.photograph ??= now;
  if (player && player.shown !== 'near') times.ready ??= now;
  if (now - shownAt > 500) {
    shownAt = now;
    const canvas = document.querySelector('.screen'), files = performance.getEntriesByType('resource'), all = gaps.reduce((a, b) => a + b, 0);
    box.textContent = Object.entries({
      screen: `${Math.round(screen.width * devicePixelRatio)} x ${Math.round(screen.height * devicePixelRatio)}`,
      window: `${innerWidth} x ${innerHeight} x ${devicePixelRatio}`,
      canvas: `${canvas.width} x ${canvas.height}`,
      picture: `${player?.shown ?? '-'} ${player ? player.time.toFixed(1) : ''}`,
      frames: `${Math.round((1000 * gaps.length) / Math.max(1, all))}`,
      longest: `${Math.round(Math.max(0, ...gaps))} ms`,
      loaded: `${(files.reduce((sum, { transferSize }) => sum + transferSize, 0) / 1e6).toFixed(1)} MB, ${files.length}`,
      paint: seconds(performance.getEntriesByName('first-contentful-paint')[0]?.startTime),
      photograph: seconds(times.photograph),
      ready: seconds(times.ready),
    }).map(([name, value]) => `${words[name]}  ${value}`).join('\n');
  }
  requestAnimationFrame(look);
}
requestAnimationFrame(look);
