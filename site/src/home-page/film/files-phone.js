// The addresses of the pictures of this form. index.js loads them for the window that needs them.
export const runs = import.meta.glob('./reel/phone-*.bin', { query: '?url&no-inline', import: 'default', eager: true });
export const stills = import.meta.glob('./rests/phone-*.avif', { query: '?url&no-inline', import: 'default', eager: true });
export { default as signs } from './signs/phone.avif?url&no-inline';
