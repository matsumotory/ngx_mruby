// With #gauge at the end of the address, a corner of the window says what this device does with the page: the pixels of
// the screen and those that are drawn, how evenly the frames come, how much has been loaded, and when the first screen
// was there. No other reader loads this file.
const { film } = window.ngxHome, box = document.createElement('pre'), isJapanese = document.documentElement.lang === 'ja';
const words = isJapanese
  ? { screen: '画面', window: '窓', canvas: '描く画素', picture: '絵', frames: '毎秒のコマ', late: '遅れたコマ', loaded: '読んだ量', paint: '最初の表示', photograph: '写真', ready: '動く準備' }
  : { screen: 'screen', window: 'window', canvas: 'drawn', picture: 'picture', frames: 'frames a second', late: 'late frames', loaded: 'loaded', paint: 'first paint', photograph: 'photograph', ready: 'ready' };
box.style.cssText = 'position: fixed; z-index: 100; left: 8px; top: 72px; margin: 0; padding: 8px; font: 12px/1.5 var(--font-mono); color: var(--color-text-primary); background: color-mix(in srgb, var(--color-bg-primary) 80%, transparent); pointer-events: none; white-space: pre;';
box.setAttribute('aria-hidden', 'true');
document.body.append(box);

const files = () => performance.getEntriesByType('resource'), whenCame = (pattern) => files().find(({ name }) => pattern.test(name))?.responseEnd;
const gaps = [], times = {}, seconds = (ms) => (ms === undefined ? '-' : `${(ms / 1000).toFixed(2)} s`);
let last = 0, shownAt = 0, late = 0, longest = 0; // the frames that came more than 25 ms after the one before, since the page has been open
function look(now) {
  if (last) {
    gaps.push(now - last);
    longest = Math.max(longest, now - last);
    if (now - last > 25) late++;
  }
  if (gaps.length > 120) gaps.shift();
  const player = window.ngxHome.film ?? film;
  // What was there before this file came is known from the time at which its own file came.
  if (document.querySelector('.photo').dataset.came) times.photograph ??= whenCame(/\/see-/) ?? now;
  if (player && player.shown !== 'near') times.ready ??= last ? now : whenCame(/-(small|full)-\d+\./) ?? now;
  last = now;
  if (now - shownAt > 500) {
    shownAt = now;
    const canvas = document.querySelector('.screen'), all = gaps.reduce((a, b) => a + b, 0);
    box.textContent = Object.entries({
      screen: `${Math.round(screen.width * devicePixelRatio)} x ${Math.round(screen.height * devicePixelRatio)}`,
      window: `${innerWidth} x ${innerHeight} x ${devicePixelRatio}`,
      canvas: `${canvas.width} x ${canvas.height}`,
      picture: `${player?.shown ?? '-'} ${player ? player.time.toFixed(1) : ''}`,
      frames: `${Math.round((1000 * gaps.length) / Math.max(1, all))}`,
      late: `${late}, ${Math.round(longest)} ms`,
      loaded: `${(files().reduce((sum, { transferSize }) => sum + transferSize, 0) / 1e6).toFixed(1)} MB, ${files().length}`,
      paint: seconds(performance.getEntriesByName('first-contentful-paint')[0]?.startTime),
      photograph: seconds(times.photograph),
      ready: seconds(times.ready),
    }).map(([name, value]) => `${words[name]}  ${value}`).join('\n');
  }
  requestAnimationFrame(look);
}
requestAnimationFrame(look);
