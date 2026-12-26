// The shaders of the home pages in the build.
//
// A shader is a template string with the comment /* glsl */ directly before
// it, in a .js file of src/home-page/:
//
//   const VERTEX = /* glsl */`
//     uniform mat4 view;  // from the world to the screen
//     void main() { gl_Position = view * vec4(vec3(${SIZE.toFixed(3)}), 1.0); }
//   `;
//
// The minifier of the build leaves the text of a string alone, so the
// comments and the indentation of a shader would go to every reader. The
// Vite plugin of this file takes them away and changes nothing else: the
// tokens of the shader stay as they are written, in their order. It works in
// the build only. The development server, and a script that imports the
// source, get the text as it is written.
//
// The parser of the build finds the strings, so no backtick, quote or comment
// mark elsewhere in the file is taken for one. What an expression ${ } puts
// in is not known here, nor what the code joins to the two ends of a string:
// whitespace beside them stays, as one character, because the text on both
// sides could otherwise grow together (`a - ${x}` with a negative x).
//
// scripts/test-glsl.mjs (npm test) checks this file on small examples, and
// that no shader of src/home-page/ is without the mark.

const MARK = /\/\*\s*glsl\s*\*\/\s*$/;

const SPACE = /[ \t\r\n\f\v]+/y;
const COMMENT = /\/\/[^\n]*|\/\*[\s\S]*?\*\//y;
// The characters that GLSL ES 3.00 allows outside comments (section 3.1 of
// its specification), without the backslash
const ALLOWED = /[A-Za-z0-9_.+\-/*%<>[\](){}^|&~=!:;,?#]/;

// Whether two characters with nothing between them can be read as one token
// or start a comment, as in `float x`, `a - -b` and `a / *`
const WORD = /[\w.]/;
const OPERATOR = /[-+*/%<>&|^=!]/;
const grow = (a, b) => (WORD.test(a) && WORD.test(b))
  || (OPERATOR.test(a) && OPERATOR.test(b) && (a === b || b === '=' || a + b === '/*'));

/**
 * The text of a shader without comments and without the whitespace that its
 * tokens do not need. `pieces` are the parts of its template string between
 * the expressions, as they are written; as many come back. A text that this
 * function could change by mistake makes it throw.
 */
export function minifyGlsl(pieces) {
  // In a line that starts with #, a space can have a meaning (#define F (x)
  // and #define F(x)), and the end of the line ends the directive.
  let directive = false;
  return pieces.map((piece) => {
    const near = (i) => JSON.stringify(piece.slice(i).split('\n')[0].slice(0, 60));
    const match = (pattern, i) => { pattern.lastIndex = i; return pattern.exec(piece)?.[0]; };
    if (piece.includes('\\')) throw new Error(`a backslash in a shader, which has neither escapes nor continued lines here: ${near(piece.indexOf('\\'))}`);
    let out = '';
    let gap = ''; // what stood between the last token and here: '', ' ' or '\n'
    let first = true; // whether the next token is the first of its line
    for (let i = 0; i < piece.length;) {
      const space = match(SPACE, i);
      if (space) {
        i += space.length;
        if (!space.includes('\n')) gap ||= ' ';
        else if (directive) {
          directive = false;
          out += '\n';
          gap = '';
        } else gap = '\n';
        first ||= space.includes('\n');
        continue;
      }
      // A comment is one space to the shader, also when it takes many lines.
      const comment = match(COMMENT, i);
      if (comment) {
        if (comment.startsWith('//') && i + comment.length === piece.length) throw new Error(`a comment of a shader that goes on after its string or into an expression: ${near(i)}`);
        gap ||= ' ';
        i += comment.length;
        continue;
      }
      const c = piece[i];
      if (piece.startsWith('/*', i)) throw new Error(`a comment of a shader without an end before the next expression or the end of the string: ${near(i)}`);
      if (!ALLOWED.test(c)) throw new Error(`a character that a shader cannot have outside a comment: ${near(i)}`);
      if (c === '#' && !directive && !first) throw new Error(`a # that is not the first of its line in a shader: ${near(i)}`);
      if (out === '' || directive || c === '#' || grow(out.at(-1), c)) out += gap;
      out += c;
      gap = '';
      directive ||= c === '#';
      first = false;
      i++;
    }
    return out + gap;
  });
}

function eachNode(node, visit) {
  if (Array.isArray(node)) for (const child of node) eachNode(child, visit);
  else if (node && typeof node === 'object') {
    if (node.type) visit(node);
    for (const child of Object.values(node)) eachNode(child, visit);
  }
}
const lineOf = (code, at) => code.slice(0, at).split('\n').length;

/** The marked template strings of a module, given its code and syntax tree. */
export function markedShaders(code, tree) {
  const found = [];
  eachNode(tree, (node) => {
    if (node.type === 'TemplateLiteral' && MARK.test(code.slice(Math.max(0, node.start - 40), node.start))) found.push(node);
  });
  return found;
}

// What stands in a shader or a part of one, and in no other string of a page
const SHADER = /\bvoid\s+main\s*\(|\bgl_[A-Z]|^\s*#\s*version\b|\bprecision\s+(?:low|medium|high)p\b|\b(?:[biu]?vec[234]|mat[234](?:x[234])?|[iu]?sampler(?:2D|3D|Cube)\w*)\b/m;

/** The strings of a module that hold a shader and have no mark. */
export function unmarkedShaders(code, tree) {
  const marked = new Set(markedShaders(code, tree));
  const found = [];
  eachNode(tree, (node) => {
    const text = node.type === 'TemplateLiteral' ? node.quasis.map((q) => q.value.raw).join(' ') : node.type === 'Literal' ? String(node.value) : '';
    if (SHADER.test(text) && !marked.has(node)) found.push({ line: lineOf(code, node.start), text: text.trim().replace(/\s+/g, ' ').slice(0, 60) });
  });
  return found;
}

/** The code of a module with its marked shaders minified. */
export function minifyShaders(code, tree) {
  const pieces = markedShaders(code, tree).flatMap((shader) => {
    const line = lineOf(code, shader.start);
    let texts;
    try {
      texts = minifyGlsl(shader.quasis.map((q) => q.value.raw));
    } catch (error) {
      throw new Error(`the shader in line ${line}: ${error.message}`);
    }
    return shader.quasis.map(({ start, end, value }, i) => {
      if (code.slice(start, end) !== value.raw) throw new Error(`the shader in line ${line} is not where the parser says`);
      return { start, end, text: texts[i] };
    });
  });
  // By place: a shader can stand in an expression of another one.
  let out = '';
  let at = 0;
  for (const { start, end, text } of pieces.sort((a, b) => a.start - b.start)) {
    out += code.slice(at, start) + text;
    at = end;
  }
  return out + code.slice(at);
}

/** The plugin, for `vite.plugins` of astro.config.mjs. */
export default function glsl() {
  return {
    name: 'ngx-mruby-glsl',
    apply: 'build',
    // Before the other plugins, on the code as it is written
    enforce: 'pre',
    transform: {
      filter: { id: /\/src\/home-page\/[^?]+\.js$/, code: /\/\*\s*glsl\s*\*\// },
      handler(code) {
        return { code: minifyShaders(code, this.parse(code)), map: null };
      },
    },
  };
}
