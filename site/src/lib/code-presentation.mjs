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
      const pieces = [];
      for (const match of source.matchAll(/\s+|\S+/g)) {
        const word = match[0];
        let start = 0;
        for (let i = 0; i < word.length; i++) {
          // Keep identifiers, member access, namespaces and closing brackets
          // together. Paths can break after /, never at their extension.
          const excerptBreak = heroTrace && word.slice(i + 1).startsWith('.incr');
          const boundary = excerptBreak
            || /[,;]/.test(word[i])
            || (word[i] === '/' && word[i + 1] !== '/' && word[i - 1] !== ':')
            || (word[i] === ':' && !/[:/]/.test(word[i + 1] ?? '') && word[i - 1] !== ':');
          if (boundary && i + 1 < word.length && (excerptBreak || !/[.\]})]/.test(word[i + 1]))) {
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
