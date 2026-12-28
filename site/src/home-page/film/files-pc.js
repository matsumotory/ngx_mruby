// The addresses of the pictures of this form. index.js loads them for the window that needs them.
export const runs = import.meta.glob('./reel/pc-*.bin', { query: '?url&no-inline', import: 'default', eager: true });
export const stills = import.meta.glob('./rests/pc-*.avif', { query: '?url&no-inline', import: 'default', eager: true });
export { default as signs } from './signs/pc.avif?url&no-inline';
