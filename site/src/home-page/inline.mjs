// A script of its own file that stands in the HTML, where it runs before the
// first paint. Its comments and its indentation stay out of the page.
export function inline(source) {
  const lines = source.split('\n').map((line) => line.trim());
  return lines.filter((line) => line && !/^(\/\/|\/?\*)/.test(line)).map((line) => line.replace(/ {1,3}\/\/ .*$/, '')).join('\n');
}
