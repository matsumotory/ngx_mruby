// The files of the way come from a host that is made for many large ones (reel/source.json, head.js), and from the host
// of the page when that one does not send them: when it does not have a file, when what it sends is not as long as the
// index says, when a file stands still, and when it has sent nothing at all for PATIENCE ms while files were asked of it,
// however many of them the reader has given up in the meantime. Then the next ones come from the host of the page, too.
const MEDIA = window.ngxHome.media, PATIENCE = 2500;
let isAway = !MEDIA, asked = 0, silence = 0, since = 0; // the files that it owes, and for how long it has sent nothing meanwhile
const silent = () => silence + (asked ? performance.now() - since : 0);
function hear(ms = 0) {
  silence = ms;
  since = performance.now();
}

/** What the host of the page has. Without a line this fails, and the next file asks the other host again. */
async function askOwn(url, options) {
  const answer = await fetch(url, options);
  isAway = true;
  return answer;
}
/** The file from the other host, or null */
async function askMedia(url, options, length) {
  const { signal } = options, own = new AbortController();
  let timer = 0, last = performance.now(), isOver = false;
  function watch() {
    const left = Math.min(PATIENCE - silent(), 4 * PATIENCE - (performance.now() - last));
    if (left > 0) timer = setTimeout(watch, left);
    else end();
  }
  /** The host does not owe this file any more: it is there, the reader has given it up, or the page has. */
  function end() {
    if (isOver) return;
    isOver = true;
    clearTimeout(timer);
    signal.removeEventListener('abort', end);
    hear(silent());
    asked--;
    own.abort();
  }
  hear(silent());
  asked++;
  signal.addEventListener('abort', end);
  watch();
  try {
    const answer = await fetch(MEDIA + url, { ...options, signal: own.signal });
    hear();
    if (answer.ok) {
      const file = { ok: true, url: answer.url, arrayBuffer: () => read(answer, file) };
      return file;
    }
  } catch { /* It goes on with the host of the page. */ }
  end();
  return null;

  async function read({ body }, file) {
    const bytes = new Uint8Array(length);
    let at = 0;
    try {
      const reader = body.getReader();
      for (let part = await reader.read(); !part.done; part = await reader.read()) {
        hear();
        last = since;
        bytes.set(part.value, at); // This fails when there is more than there should be.
        at += part.value.length;
      }
    } catch { at = -1; }
    end();
    if (at === length) return bytes.buffer;
    signal.throwIfAborted(); // The reader has gone elsewhere.
    const other = await askOwn(url, options);
    file.url = other.url; // Who asks when the file came means this one.
    return other.arrayBuffer();
  }
}

/** A file of the way with so many bytes, as fetch() gives it */
export async function bringFile(url, options, length) {
  options.signal.throwIfAborted();
  if (!isAway) {
    const answer = await askMedia(url, options, length);
    if (answer) return answer;
    options.signal.throwIfAborted();
  }
  return askOwn(url, options);
}
