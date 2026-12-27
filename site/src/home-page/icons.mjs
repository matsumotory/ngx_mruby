// The line drawings on what can be pressed on the home pages
const icon = (name, path) => `<svg class="icon icon-${name}" viewBox="0 0 24 24" aria-hidden="true">${path}</svg>`;
export const ICONS = {
  copy: icon('copy', '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4V4h11v1"/>') + icon('done', '<path d="m5 13 5 5 9-11"/>'),
  more: icon('more', '<path d="M5 12h14"/><path class="upright" d="M12 5v14"/>'),
  close: icon('close', '<path d="m6 6 12 12M18 6 6 18"/>'),
  motion: icon('stop', '<path d="M8 6v12M16 6v12"/>') + icon('start', '<path d="m8 5 11 7-11 7z"/>'),
};
