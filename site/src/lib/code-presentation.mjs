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
  yaml: 'YAML', yml: 'YAML', text: 'Text', txt: 'Text', c: 'C', js: 'JavaScript', javascript: 'JavaScript',
};
// Puts a <wbr> after each _ - , : :: { ( [ / and before each . that leads
// a name, in the text nodes of a unit (not at its end): the places where a
// unit wider than its whole line breaks first.
function addSoftBreaks(nodes) {
  for (let n = 0; n < nodes.length; n++) {
    const node = nodes[n];
    if (node.type === 'text') {
      const parts = node.value.split(/(?<=[_\-,{(\[\/])(?=[^\s,;)\]}])|(?<=[^:]:)(?=[^:\s,;)\]}])|(?<=\w)(?=\.\w)|(?<=::)(?=\w)/);
      if (parts.length > 1) {
        const out = parts.flatMap((value, i) => i ? [{ type: 'element', tagName: 'wbr', properties: {}, children: [] }, { type: 'text', value }] : [{ type: 'text', value }]);
        nodes.splice(n, 1, ...out);
        n += out.length - 1;
      }
    } else if (node.children) addSoftBreaks(node.children);
  }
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
      const name = LANGUAGE_NAMES[codeBlock.language];
      if (name && !find(header, 'title')) header.children.unshift({ type: 'element', tagName: 'span', properties: { className: ['title', 'language-title'] }, children: [{ type: 'text', value: name }] });
      header.properties.className.push('code-toolbar');
      header.children.push(copy);
    },
    postprocessRenderedLine({ renderData, codeBlock }) {
      const line = renderData.lineAst;
      const code = line.children.find(node => node.properties?.className?.includes('code'));
      if (!code) return;
      const source = textOf(code);
      const trace = codeBlock.meta.split(/\s+/).includes('trace');
      const heroTrace = codeBlock.meta.split(/\s+/).includes('hero-trace');
      const route = trace && codeBlock.language === 'ruby' && source.match(/mock-model-([ab])"\s*=>/);
      if (trace && (/\.incr\b|count > limit/.test(source) || route)) {
        line.properties.className.push('trace-decision');
        if (route) line.properties.dataTraceRoute = route[1];
      }
      // Work from an immutable tree. One atomic inline box per lexical unit
      // replaces the nested nowrap/wbr edges used by the v2 phone rendering.
      const original = { ...code, children: [...code.children] };
      // Which characters of the line are inside a string literal ("...",
      // '...'), with backslash escapes; the quotes count as inside.
      const ruby = /^(ruby|rb|crystal|js|javascript|ts|typescript)$/.test(codeBlock.language);
      const inString = [];
      // In Ruby, the code of an interpolation #{...} in a double-quoted
      // string is outside the string.
      for (let i = 0, quote = '', interp = 0; i < source.length; i++) {
        const c = source[i];
        if (interp) {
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
          const outside = !inString[at] || (inString[at] && !inString[at + 1] && /["']/.test(word[i]));
          const methodCall = ruby && !inString[at + 1] && word[i + 1] === '.' && /[A-Za-z_]/.test(word[i + 2] ?? '') && /[\w)\]"'?!]/.test(word[i]) && !/\d/.test(word[i]);
          const excerptBreak = heroTrace && word.slice(i + 1).startsWith('.incr');
          const boundary = excerptBreak || (outside && (
            /[,;([{]/.test(word[i])
            || methodCall
            || (word[i] === '/' && word[i + 1] !== '/' && word[i - 1] !== ':')
            || (word[i] === ':' && !/[:/]/.test(word[i + 1] ?? '') && word[i - 1] !== ':')));
          if (boundary && i + 1 < word.length && (excerptBreak || methodCall || !/[.\]})]/.test(word[i + 1]))) {
            pieces.push({ start: match.index + start, end: match.index + i + 1 });
            start = i + 1;
          }
        }
        pieces.push({ start: match.index + start, end: match.index + word.length });
      }
      if (trace) {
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
        const marks = trace ? [...word.matchAll(/demo-free|mock-model-[ab]|(?:Nginx::)?HTTP_TOO_MANY_REQUESTS|local_api_[ab]|local-upstream-[ab]|\b429\b/g)] : [];
        for (const mark of marks) {
          const at = start + mark.index;
          children.push(...slice(original, offset, at).children);
          children.push({ type: 'element', tagName: 'span', properties: { className: [
            /^(demo-free|mock-model-[ab])$/.test(mark[0]) ? 'trace-input' : 'trace-result',
          ] }, children: slice(original, at, at + mark[0].length).children });
          offset = at + mark[0].length;
        }
        children.push(...slice(original, offset, end).children);
        // A unit wider than its line must break inside: give it the places
        // between the parts of names and of a string's content first, so
        // that it breaks there rather than at any character.
        if (word.length > 16) addSoftBreaks(children);
        return [{ type: 'element', tagName: 'span', properties: { className: ['code-unit', ...(trace && word === 'count > limit' ? ['trace-comparison'] : [])] }, children }];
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
