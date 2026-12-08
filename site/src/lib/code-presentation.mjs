// Only the rendered HAST changes. Expressive Code keeps its source and copy
// payload intact. Slice syntax spans at whitespace and operator boundaries;
// identifiers, namespaces and file extensions stay intact.
const textOf = node => node.type === 'text' ? node.value : (node.children ?? []).map(textOf).join('');
function slice(node, start, end) {
  if (node.type === 'text') return { ...node, value: node.value.slice(start, end) };
  let offset = 0;
  const children = [];
  for (const child of node.children ?? []) {
    const length = textOf(child).length;
    if (offset < end && offset + length > start) children.push(slice(child, Math.max(0, start - offset), Math.min(length, end - offset)));
    offset += length;
  }
  return { ...node, children };
}
// The title of a block without one: the name of its language.
const LANGUAGE_NAMES = {
  ruby: 'Ruby', rb: 'Ruby', nginx: 'nginx', console: 'Shell', sh: 'Shell', bash: 'Shell', shell: 'Shell',
  http: 'HTTP', json: 'JSON', toml: 'TOML', markdown: 'Markdown', md: 'Markdown', dockerfile: 'Dockerfile',
  yaml: 'YAML', yml: 'YAML', text: 'Text', txt: 'Text', plaintext: 'Text', c: 'C', js: 'JavaScript', javascript: 'JavaScript',
};
// A unit wider than its whole line must break inside. It breaks first at
// the token boundaries inside it (after , : { ( [ / ? & ; =, and before the .
// that leads a name), then inside a namespace after ::, and only last inside
// a name after _ or -: each namespace and each name with those characters is
// an inline-block of its own (class code-name, site.css), which the browser
// breaks inside only when it is itself wider than the line. A mark (marks:
// [{ s, e, cls }], offsets in source) has no token boundary inside it. A
// result mark breaks after its :: and _ in the same order as an unmarked
// name, so that a constant wider than a phone's line breaks between its
// parts and not at an arbitrary character; each part keeps the mark. An
// input mark is never split, since its dashed box would be cut in two.
function nestedUnit(original, source, start, end, marks) {
  const inMark = (p) => marks.some((m) => p > m.s && p < m.e);
  const inInputMark = (p) => marks.some((m) => m.cls === 'trace-input' && p > m.s && p < m.e);
  const wbr = () => ({ type: 'element', tagName: 'wbr', properties: {}, children: [] });
  const leaf = (a, b) => {
    const out = [];
    let o = a;
    for (const m of marks) {
      if (m.e <= a || m.s >= b) continue;
      const ms = Math.max(a, m.s), me = Math.min(b, m.e);
      if (ms > o) out.push(...slice(original, o, ms).children);
      out.push({ type: 'element', tagName: 'span', properties: { className: [m.cls] }, children: slice(original, ms, me).children });
      o = me;
    }
    if (o < b) out.push(...slice(original, o, b).children);
    return out;
  };
  const cut = (a, b, re) => {
    const ps = [a];
    for (const m of source.slice(a, b).matchAll(re)) {
      const p = a + m.index + m[0].length;
      if (p > a && p < b && !inInputMark(p)) ps.push(p);
    }
    ps.push(b);
    return [...new Set(ps)].sort((x, y) => x - y);
  };
  const join = (ps, f) => ps.slice(0, -1).flatMap((p, i) => [...(i ? [wbr()] : []), ...f(p, ps[i + 1])]);
  const name = (children) => [{ type: 'element', tagName: 'span', properties: { className: ['code-name'] }, children }];
  const part = (a, b) => (b - a > 3 && /[_-]./.test(source.slice(a, b)) ? name(join(cut(a, b, /[_-](?=.)/g), leaf)) : leaf(a, b));
  const seg = (a, b) => (source.slice(a, b).includes('::') ? name(join(cut(a, b, /::(?=\w)/g), part)) : part(a, b));
  const bounds = [start];
  for (let p = start + 1; p < end; p++) {
    const c = source[p - 1], n = source[p];
    const ok = /[,{(\[?&;]/.test(c)
      || (c === '=' && !/[=!<>~]/.test(source[p - 2] ?? '') && !/[=>~]/.test(n))
      || (c === '/' && /\S/.test(source[p - 2] ?? ' ') && n !== '/')
      || (c === ':' && source[p - 2] !== ':' && n !== ':')
      || (n === '.' && /[\w)\]]/.test(c) && /[A-Za-z_]/.test(source[p + 1] ?? ''));
    if (ok && !inMark(p) && !/[\s,;)\]}]/.test(n)) bounds.push(p);
  }
  bounds.push(end);
  return join(bounds, seg);
}
export const codePresentation = {
  name: 'Readable code units',
  hooks: {
    postprocessRenderedBlock({ renderData, codeBlock }) {
      const find = (node, name) => node.properties?.className?.includes(name)
        ? node : (node.children ?? []).map(child => find(child, name)).find(Boolean);
      const frame = find(renderData.blockAst, 'frame');
      if (!frame) return;
      // A short excerpt has no toolbar, copy action or editor frame in its DOM.
      if (codeBlock.meta.split(/\s+/).includes('hero-trace')) {
        frame.properties.translate = 'no';
        frame.children = frame.children.filter(node => node.tagName === 'pre');
        return;
      }
      const copy = frame.children.find(node => node.properties?.className?.includes('copy'));
      if (!copy) return;
      frame.children = frame.children.filter(node => node !== copy);
      let header = frame.children.find(node => node.properties?.className?.includes('header'));
      if (!header) {
        header = { type: 'element', tagName: 'div', properties: { className: ['header'] }, children: [] };
        frame.children.unshift(header);
      }
      // A block without a title gets the name of its language in the title
      // row, so that the row that holds the copy button is not an empty
      // band (DESIGN.md, "Components", code blocks).
      // A fence without a language (plaintext) is Text; another language
      // without a name of its own shows its id.
      const name = LANGUAGE_NAMES[codeBlock.language] ?? (codeBlock.language && codeBlock.language !== 'plaintext' ? codeBlock.language : 'Text');
      if (name && !find(header, 'title')) {
        header.children.unshift({ type: 'element', tagName: 'span', properties: { className: ['title', 'language-title'] }, children: [{ type: 'text', value: name }] });
        // The label is a title: the frame takes the padding and the color
        // of titled frames (site.css, .frame.has-title).
        if (!frame.properties.className.includes('has-title')) frame.properties.className.push('has-title');
      }
      header.properties.className.push('code-toolbar');
      header.children.push(copy);
    },
    postprocessRenderedLine({ renderData, codeBlock }) {
      const line = renderData.lineAst;
      const code = line.children.find(node => node.properties?.className?.includes('code'));
      if (!code) return;
      const source = textOf(code);
      const meta = codeBlock.meta.split(/\s+/);
      // trace: the shared dict example (the key demo-free and its 429).
      // gateway-trace: the AI gateway example (AgentGatewayHome.astro), whose
      // followed value is the model and whose result is the provider and the
      // credential that nginx sends to it (DESIGN.md, value marks).
      const gateway = meta.includes('gateway-trace');
      const trace = meta.includes('trace') || gateway;
      const heroTrace = meta.includes('hero-trace');
      if (gateway ? /\broute\(r, spec\['provider'\]\)/.test(source) : trace && /\.incr\b|count > limit/.test(source)) {
        line.properties.className.push('trace-decision');
      }
      // The marks of the line, with offsets in source. The gateway's marks
      // are matched on the whole line, since the provider of a log line is
      // known only from the key before it. The provider is the result: the
      // id that the log writes, as the table of the page shows it.
      const lineMarks = gateway ? [
        ...[...source.matchAll(/mock-claude-large|mock-gpt/g)].map((m) => ({ s: m.index, e: m.index + m[0].length, cls: 'trace-input' })),
        ...[...source.matchAll(/(?<="provider":)"[ab]"/g)].map((m) => ({ s: m.index, e: m.index + m[0].length, cls: 'trace-result' })),
      ] : [];
      // Work from an immutable tree. One atomic inline box per lexical unit
      // replaces the nested nowrap/wbr edges used by the v2 phone rendering.
      const original = { ...code, children: [...code.children] };
      // Which characters of the line are inside a string literal ("...",
      // '...'), with backslash escapes; the quotes count as inside.
      const ruby = /^(ruby|rb|crystal|js|javascript|ts|typescript)$/.test(codeBlock.language);
      const inString = [];
      // Which characters are inside the code of an interpolation #{...}: a
      // short expression such as #{r.uri} does not break inside.
      const inInterp = [];
      // In Ruby, the code of an interpolation #{...} in a double-quoted
      // string is outside the string.
      for (let i = 0, quote = '', interp = 0; i < source.length; i++) {
        const c = source[i];
        if (interp) {
          inInterp[i] = true;
          if (c === '{') interp++;
          else if (c === '}' && --interp === 0) { inString[i] = true; continue; }
          if (interp) continue;
        }
        if (quote) {
          inString[i] = true;
          if (c === '\\') { inString[++i] = true; continue; }
          if (ruby && quote === '"' && c === '#' && source[i + 1] === '{') { inString[++i] = true; interp = 1; continue; }
          if (c === quote) quote = '';
        } else if ((c === '"' || c === "'") && !/\w/.test(source[i - 1] ?? '')) {
          quote = c;
          inString[i] = true;
        }
      }
      const pieces = [];
      for (const match of source.matchAll(/\s+|\S+/g)) {
        const word = match[0];
        let start = 0;
        for (let i = 0; i < word.length; i++) {
          // Code breaks only between tokens (DESIGN.md, "Components", code
          // blocks): after , ; ( [ {, after / in a path, after the : of a
          // header or key, and in Ruby before the . of a method call. Never
          // inside a string literal (only its spaces break), a name, a
          // namespace (::) or a file extension.
          const at = match.index + i;
          // The character before the break is outside a string; a string
          // may start right after it (after [ or ( or a space).
          const outside = (!inString[at] || (inString[at] && !inString[at + 1] && /["']/.test(word[i]))) && !inInterp[at];
          // The : that starts a Ruby symbol (:client, [:model]) belongs to
          // the name after it.
          const symbol = ruby && word[i] === ':' && /[A-Za-z_]/.test(word[i + 1] ?? '') && !/[\w)\]"'?!:]/.test(word[i - 1] ?? '');
          const methodCall = ruby && !inString[at + 1] && !inInterp[at] && word[i + 1] === '.' && /[A-Za-z_]/.test(word[i + 2] ?? '') && /[\w)\]"'?!]/.test(word[i]) && !/\d/.test(word[i]);
          const excerptBreak = heroTrace && word.slice(i + 1).startsWith('.incr');
          const boundary = excerptBreak || (outside && (
            /[,;([{]/.test(word[i])
            || methodCall
            || (word[i] === '/' && i > 0 && word[i + 1] !== '/' && word[i - 1] !== ':')
            || (word[i] === ':' && !symbol && !/[:/]/.test(word[i + 1] ?? '') && word[i - 1] !== ':')));
          if (boundary && i + 1 < word.length && (excerptBreak || methodCall || !/[.\]})]/.test(word[i + 1]))) {
            pieces.push({ start: match.index + start, end: match.index + i + 1 });
            start = i + 1;
          }
        }
        pieces.push({ start: match.index + start, end: match.index + word.length });
      }
      if (trace && !gateway) {
        const decision = source.indexOf('count > limit');
        if (decision >= 0) {
          const end = decision + 'count > limit'.length;
          const first = pieces.findIndex(piece => piece.start === decision);
          const last = pieces.findIndex(piece => piece.end === end);
          if (first >= 0 && last >= first) pieces.splice(first, last - first + 1, { start: decision, end });
        }
      }
      code.children = pieces.flatMap(({ start, end }) => {
        const word = source.slice(start, end);
        if (/^\s+$/.test(word)) return slice(original, start, end).children;
        const children = [];
        let offset = start;
        const marks = gateway
          ? lineMarks.filter((m) => m.s >= start && m.e <= end).map((m) => Object.assign([source.slice(m.s, m.e)], { index: m.s - start, cls: m.cls }))
          : trace ? [...word.matchAll(/demo-free|(?:Nginx::)?HTTP_TOO_MANY_REQUESTS|\b429\b/g)].map((m) => Object.assign(m, { cls: m[0] === 'demo-free' ? 'trace-input' : 'trace-result' })) : [];
        const unitClass = ['code-unit', ...(trace && word === 'count > limit' ? ['trace-comparison'] : [])];
        // Every unit gets the break points inside it (nestedUnit), whatever
        // its length: at 200% text a short name such as Nginx::DECLINED or
        // mruby_set_code is wider than a phone's line too, and without them
        // the browser breaks it at an arbitrary character. The break points
        // are used only by a unit wider than its line.
        if (word.length > 1) {
          const ranges = marks.map((m) => ({ s: start + m.index, e: start + m.index + m[0].length, cls: m.cls }));
          return [{ type: 'element', tagName: 'span', properties: { className: unitClass }, children: nestedUnit(original, source, start, end, ranges) }];
        }
        for (const mark of marks) {
          const at = start + mark.index;
          children.push(...slice(original, offset, at).children);
          children.push({ type: 'element', tagName: 'span', properties: { className: [mark.cls] }, children: slice(original, at, at + mark[0].length).children });
          offset = at + mark[0].length;
        }
        children.push(...slice(original, offset, end).children);
        return [{ type: 'element', tagName: 'span', properties: { className: unitClass }, children }];
      });
      // The indentation keeps its spaces together (white-space: pre while
      // the code area is wide), which leaves no break opportunity before
      // the first unit: a unit that does not fit after a deep indentation
      // would stay on that line and overflow the block at 200% text. A
      // <wbr> after the indentation lets the unit move to the next line.
      // The first unit of a line may use the room that the first line has
      // beyond the content box: the hanging indent (site.css) puts the
      // content box min(K, cap) characters right of the line's start, where
      // K is data-ec-indent (the indentation plus 3), and the first line
      // starts at the indentation. Without it, a name such as
      // mruby_content_handler_code that fits after its indentation broke
      // inside at 402 px. fw-N is that room while the code area is wide
      // (cap 15), fn-N while it holds fewer than 32 characters (cap 5).
      const k = Number(line.properties.dataEcIndent ?? 0);
      const indent = source.length - source.trimStart().length;
      const first = code.children.find(node => node.properties?.className?.includes('code-unit'));
      if (first && k) first.properties.className.push(`fw-${Math.max(0, Math.min(k, 15) - indent)}`, `fn-${Math.max(0, Math.min(k, 5) - indent)}`);
      const at = code.children.findIndex(node => node.properties?.className?.includes('indent'));
      if (at >= 0) code.children.splice(at + 1, 0, { type: 'element', tagName: 'wbr', properties: {}, children: [] });
    },
  },
};
