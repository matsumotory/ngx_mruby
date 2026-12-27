// The line drawings on what can be pressed on the home pages
const icon = (name, path) => `<svg class="icon icon-${name}" viewBox="0 0 24 24" aria-hidden="true">${path}</svg>`;
export const ICONS = {
  copy: icon('copy', '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4V4h11v1"/>') + icon('done', '<path d="m5 13 5 5 9-11"/>'),
  page: icon('page', '<path d="M7 3.5h7L18.5 8v12.5H7z"/><path d="M14 3.5V8h4.5M10 13h5.5M10 16.5h5.5"/>'),
  close: icon('close', '<path d="m6 6 12 12M18 6 6 18"/>'),
  start: icon('start', '<path d="m8 5.5 10.500 6.500L8 18.500z"/>'),
  pause: icon('pause', '<path d="M8.500 6.500v11M15.500 6.500v11"/>'),
  again: icon('again', '<path d="M5.500 12a6.500 6.500 0 1 0 2-4.700"/><path d="M8.200 3.500 7.300 7.500l4 .9"/>'),
  top: icon('top', '<path d="M12 18.500V6M6.500 11 12 5.500l5.500 5.500"/>'),
};
