// The pictures of the home page, drawn at build time as inline SVG
// (site/DESIGN.md, "The pictures of the home page"). Every picture uses the
// same parts: a circle sends, the gray tube is nginx, the red ring is Ruby,
// and a dark plate is a destination. A request passes the ring or turns
// back at it with its status.
//
// Each function returns the wide picture, or with v = 1 the tall one of a
// phone. One unit is one CSS pixel at the widths of the design. The center
// of the 1120 px container is 0 in the wide pictures, and the center of a
// 402 px screen in the tall ones.
import { strand, path, WIDE, TALL } from './geom.js';

const R0 = Math.round;
const numbers = (d) => d.match(/-?\d+(\.\d+)?/g).map(Number);
const attr = (s) => s.replaceAll('&', '&amp;').replaceAll('"', '&quot;');

const text = (x, y, s, cls = '', anchor) => `<text x="${x}" y="${y}"${cls ? ` class="${cls}"` : ''}${anchor ? ` text-anchor="${anchor}"` : ''}>${s}</text>`;
const at = (x, y, s) => x || y ? `<g transform="translate(${x} ${y})">${s}</g>` : s;

// The gradients, which give the tube its roundness, the ring its far side
// and the coming lines their distance. id names the picture: a page holds
// the ids of all of them.
const gradient = (id, box, stops) => `<linearGradient id="${id}" ${box}>${stops}</linearGradient>`;
const WALL = '<stop class="wall-edge"/><stop offset=".45" class="wall-middle"/><stop offset="1" class="wall-edge"/>';
const SHADE = '<stop class="shade-from"/><stop offset="1" class="shade-to"/>';
const FADE = '<stop class="fade-from"/><stop offset="1" class="fade-to"/>';

function svg(id, v, box, label, parts, { cls = '', up = false, fade = false } = {}) {
  const defs = [
    gradient(`${id}-wall`, up ? '' : 'x2="0" y2="1"', WALL),
    gradient(`${id}-shade`, `gradientUnits="userSpaceOnUse" ${up ? 'x2="0" y1="-30" y2="0"' : 'x1="-40" x2="0"'}`, SHADE),
    fade ? gradient(`${id}-fade`, `gradientUnits="userSpaceOnUse" ${v ? 'x2="0" y1="-176" y2="-104"' : 'x1="-730" x2="-540"'}`, FADE) : '',
  ].join('');
  return `<svg class="art ${v ? 'tall' : 'wide'}${cls}" viewBox="${box.join(' ')}" width="${box[2]}" height="${box[3]}" role="img" aria-label="${attr(label)}"><defs>${defs}</defs>${parts.join('')}</svg>`;
}

// nginx: a tube, hu half its length and hw half its width. The lines enter
// at the open mouth. up is the tube that stands upright.
const tube = (id, up, hu, hw, e, x = 0) => at(x, 0, `<g class="tube">${up
  ? `<path class="wall" fill="url(#${id}-wall)" d="M${-hw} ${-hu}V${hu}A${hw} ${e} 0 0 0 ${hw} ${hu}V${-hu}"/><ellipse class="mouth" cy="${-hu}" rx="${hw}" ry="${e}"/>`
  : `<path class="wall" fill="url(#${id}-wall)" d="M${-hu} ${-hw}H${hu}A${e} ${hw} 0 0 1 ${hu} ${hw}H${-hu}"/><ellipse class="mouth" cx="${-hu}" rx="${e}" ry="${hw}"/>`}</g>`);

// Ruby: a ring as its far half and its near half. The lines are drawn
// between the two.
function ring(id, up, r, e, w, x = 0, y = 0) {
  const halves = (r, e) => up
    ? [`M${-r} 0A${r} ${e} 0 0 1 ${r} 0`, `M${-r} 0A${r} ${e} 0 0 0 ${r} 0`]
    : [`M0 ${-r}A${e} ${r} 0 0 0 0 ${r}`, `M0 ${-r}A${e} ${r} 0 0 1 0 ${r}`];
  const outer = halves(r, e);
  const light = halves(r - w * .25, e - w * .25)[1];
  const half = (cls, d, top) => at(x, y, `<g class="ring ${cls}"><path class="ring-edge" d="${d}" stroke-width="${w}"/><path class="ring-body" d="${d}" stroke-width="${w - 4}"/>${top}</g>`);
  return [
    half('far', outer[0], `<path stroke="url(#${id}-shade)" d="${outer[0]}" stroke-width="${w - 4}"/>`),
    half('near', outer[1], `<path class="ring-light" d="${light}" stroke-width="${R0(w / 9)}"/>`),
  ];
}

// The part of a cubic Bezier curve between a and b, for a gap: where two
// lines cross, the lower one is cut so that the upper one shows.
function part(curve, a, b) {
  const mix = (p, q, t) => p.map((e, i) => e + (q[i] - e) * t);
  const cut = ([p, q, r, s], t) => {
    const x = mix(p, q, t), y = mix(q, r, t), z = mix(r, s, t), m = mix(x, y, t), n = mix(y, z, t), o = mix(m, n, t);
    return [[p, x, m, o], [o, n, z, s]];
  };
  const piece = cut(cut(curve, b)[0], a / b)[1].map((q) => q.map(R0));
  return `M${piece[0].join(' ')}C${piece.slice(1).map((q) => q.join(' ')).join(' ')}`;
}
const request = (d, cls = '') => `<path class="request${cls}" d="${d}" pathLength="1"/>`;
const gap = (d) => `<path class="gap" d="${d}"/>`;
// The arrowhead at the end of a path, in the direction of its last segment.
function head(d, s) {
  const n = numbers(d), end = n.slice(-2), before = n.slice(-4, -2);
  const angle = Math.atan2(end[1] - before[1], end[0] - before[0]) * 180 / Math.PI;
  return `<path class="tip" d="M${R0(s * 1.5)} 0L${-R0(s * .6)} ${-s}L${R0(-s * .1)} 0L${-R0(s * .6)} ${s}Z" transform="translate(${end})rotate(${R0(angle)})"/>`;
}
const sender = (x, y, r, s) => `<g class="sender"><circle cx="${x}" cy="${y}" r="${r}"/>${s ? text(x, y + R0(r * .32), s, '', 'middle') : ''}</g>`;
const plate = (x, y, w, h, s, cls = '') => `<g class="plate${cls}"><rect x="${x - w / 2}" y="${y - h / 2}" width="${w}" height="${h}"/>${text(x, y + 6, s, 'mid', 'middle')}</g>`;
const tag = (x, y, w, s) => at(x, y, `<g class="tag"><rect x="${-w / 2}" y="-17" width="${w}" height="34" rx="17"/>${text(0, 5, s, '', 'middle')}</g>`);
// The end of a request that turned back, with its status.
const refused = (d, s, x, y, status, anchor = 'end') => `<g class="refused">${head(d, s)}${text(x, y, status, 'status mid', anchor)}</g>`;
const arrived = (s, ...paths) => `<g class="arrived">${paths.map((d) => head(d, s)).join('')}</g>`;

// The whole: a tangle of requests enters nginx, passes the ring in order
// and leaves for two places. Three requests are drawn in full, and the
// third turns back.
export function hero(L, v) {
  const id = `hero${v}`, c = v ? TALL : WIDE;
  const many = `<g class="many" stroke="url(#${id}-fade)">${Array.from({ length: c.n }, (_, i) => `<path class="line-${i * c.q % 3}" d="${path(strand(c, i, 1), v)}"/>`).join('')}</g>`;
  // Each request as its first curve, which has the gap, and the rest.
  const one = (q) => q.map(([first, rest]) => {
    const n = numbers(first);
    return `<g class="one">${gap(part([[n[0], n[1]], [n[2], n[3]], [n[4], n[5]], [n[6], n[7]]], 0, v ? .8 : .86))}${request(first + rest)}</g>`;
  }).join('');
  const ends = (q, s, status) => q.map(([first, rest], i) => `<g class="end-${i}">${head(first + rest, s)}${i === 2 ? status : ''}</g>`).join('');
  const dots = '<circle class="dot"/>'.repeat(3);
  if (v) {
    const [far, near] = ring(id, 1, 68, 22, 15);
    const q = [
      ['M-150 -134C-142 -88 -18 -92 -18 -44', 'C-18 -20 -18 20 -20 52C-30 92 -121 78 -121 118'],
      ['M88 -134C84 -96 18 -90 18 -44', 'C18 -20 18 20 20 52C30 92 121 78 121 118'],
      ['M88 -134C92 -100 50 -80 48 -46', 'C46 -16 70 -14 84 -38C100 -66 140 -78 117 -115'],
    ];
    return svg(id, 1, [-201, -186, 402, 372], L.hero, [
      tube(id, 1, 56, 126, 25), far, many, one(q), near,
      sender(-150, -140, 8), sender(88, -140, 8),
      plate(-121, 151, 120, 46, L.model), plate(121, 151, 120, 46, L.mcp),
      ends(q, 8, text(181, -82, '403', 'status right', 'end')),
      text(-181, -160, L.app, 'left'), text(181, -160, L.agent, 'right', 'end'),
      text(-114, 46, 'nginx', 'nginx left'), text(114, 46, 'Ruby', 'ruby right', 'end'), dots,
    ], { cls: ' first', up: true, fade: true });
  }
  const [far, near] = ring(id, 0, 118, 36, 27);
  const q = [
    ['M-552 -176C-390 -176 -340 -38 -176 -34', 'H120C240 -34 270 -158 396 -158'],
    ['M-552 176C-400 176 -340 38 -176 34', 'H120C240 34 270 158 396 158'],
    ['M-552 176C-410 190 -340 88 -200 86', 'L-72 84C-19 84 -19 124 -72 124L-200 126C-270 130 -280 190 -360 228'],
  ];
  return svg(id, 0, [-1000, -262, 2000, 524], L.hero, [
    tube(id, 0, 180, 178, 46), far, many, one(q), near,
    sender(-552, -176, 10), sender(-552, 176, 10),
    plate(486, -158, 148, 76, L.model), plate(486, 158, 148, 76, L.mcp),
    ends(q, 9, text(-386, 244, '403', 'status right', 'end')),
    text(-562, -204, L.app, 'left'), text(-562, 216, L.agent, 'left'),
    text(-104, -138, 'nginx', 'nginx mid', 'middle'), text(0, -144, 'Ruby', 'ruby mid', 'middle'), dots,
  ], { cls: ' first', fade: true });
}

// The model that a request names decides its destination. A model that is
// not allowed gets 403.
export function route(L, v) {
  const id = `route${v}`;
  if (v) {
    const [far, near] = ring(id, 1, 84, 27, 18);
    const q = ['M-141 -124C-141 -70 -34 -66 -32 -14V20C-32 64 110 58 110 111', 'M-20 -124C-20 -80 32 -60 32 -14V20C32 64 -110 58 -110 111', 'M100 -124C100 -92 62 -78 60 -44C58 -18 84 -18 94 -42C108 -72 156 -78 133 -112'];
    return svg(id, 1, [-201, -178, 402, 356], L.route, [
      tube(id, 1, 60, 138, 30), far, request(q[0]), gap(part([[32, 20], [32, 64], [-110, 58], [-110, 111]], .22, .42)), request(q[1]), request(q[2], ' stopped'), near,
      sender(-141, -148, 24, 'B'), sender(-20, -148, 24, 'A'), sender(100, -148, 24, 'C'),
      plate(-110, 151, 64, 52, 'A', ' letter'), plate(110, 151, 64, 52, 'B', ' letter'),
      arrived(8, q[0], q[1]), refused(q[2], 8, 181, -78, '403'),
    ], { up: true });
  }
  const [far, near] = ring(id, 0, 112, 35, 27);
  const q = ['M-508 -100C-330 -100 -280 -30 -150 -26H60C240 -26 300 80 472 80', 'M-508 0C-330 0 -280 26 -150 26H60C240 26 300 -80 472 -80', 'M-508 100C-340 100 -290 74 -190 72L-76 70C-23 70 -23 114 -76 114L-190 116C-280 120 -320 134 -388 152'];
  return svg(id, 0, [-1000, -166, 2000, 332], L.route, [
    tube(id, 0, 160, 158, 42), far, request(q[0]), gap(part([[60, 26], [240, 26], [300, -80], [472, -80]], .36, .54)), request(q[1]), request(q[2], ' stopped'), near,
    sender(-534, -100, 26, 'B'), sender(-534, 0, 26, 'A'), sender(-534, 100, 26, 'C'),
    plate(524, -80, 72, 72, 'A', ' letter'), plate(524, 80, 72, 72, 'B', ' letter'),
    arrived(10, q[0], q[1]), refused(q[2], 10, -414, 162, '403'),
  ]);
}

// The tokens of the answers are counted at the ring and pile up in a cup,
// whose rim is the budget. The pile passes the rim, because the last answer
// is counted after it was relayed, and the next request gets 429.
const pile = (x, y, rows, step) => `<g class="pile">${rows.map((n, i) => `<path style="--row:${(i / rows.length).toFixed(2)}" d="${Array.from({ length: n }, (_, k) => `M${R0(x + (k - (n - 1) / 2) * step)} ${R0(y - i * step * .88)}h0`).join('')}"/>`).join('')}</g>`;
export function budget(L, v) {
  const id = `budget${v}`;
  const flow = (answer, stopped, far, near) => `${far}<path class="thread" d="${answer}"/><path class="tokens" d="${answer}"/>${request(stopped, ' stopped')}${near}`;
  if (v) {
    const [far, near] = ring(id, 0, 60, 20, 16, -10, -66);
    const answer = 'M77 -66H36C-60 -66 -100 -66 -146 -66', stopped = 'M-158 -8C-124 -8 -98 -23 -64 -24C-17 -24 -17 3 -64 4C-104 8 -114 34 -142 60';
    return svg(id, 1, [-201, -152, 402, 304], L.budget, [
      tube(id, 0, 70, 142, 24, -10), flow(answer, stopped, far, near), pile(-10, 119, [8, 8, 8, 8, 6, 4, 2, 0, 1], 12), '<path class="cup" d="M-72 66H-61V128H41V66H52"/>',
      sender(-168, -66, 9), sender(-168, -8, 9), plate(129, -66, 104, 48, L.model),
      `<g class="answered">${head(answer, 8)}</g>`, refused(stopped, 8, -181, 94, '429', 'start'),
    ]);
  }
  const [far, near] = ring(id, 0, 82, 27, 24, 0, -84);
  const answer = 'M408 -84H60C-160 -84 -300 -84 -514 -84', stopped = 'M-530 10C-380 10 -300 -28 -190 -30L-70 -32C-13 -32 -13 10 -70 10L-190 12C-290 16 -320 80 -396 112';
  return svg(id, 0, [-1000, -194, 2000, 388], L.budget, [
    tube(id, 0, 172, 186, 46), flow(answer, stopped, far, near), pile(0, 158, [9, 9, 9, 9, 9, 7, 5, 3, 0, 1], 16), '<path class="cup" d="M-96 86H-80V170H80V86H96"/>',
    sender(-544, -84, 12), sender(-544, 10, 12), plate(486, -84, 148, 72, L.model),
    `<g class="answered">${head(answer, 10)}</g>`, refused(stopped, 10, -422, 126, '429'),
  ]);
}

// Two tool calls of one agent. The allowed tool reaches the MCP server, and
// the other gets 403. The names are those of
// test/t/cases/mcp_tool_authorization.rb.
export function tools(L, v) {
  const id = `tools${v}`;
  if (v) {
    const [far, near] = ring(id, 1, 84, 27, 18);
    const q = ['M-40 -160C-110 -130 -34 -60 -30 0S0 84 0 111', 'M-40 -160C84 -152 64 -88 60 -44C58 -18 84 -18 94 -42C104 -66 134 -70 109 -100'];
    return svg(id, 1, [-201, -178, 402, 356], L.tools, [
      tube(id, 1, 60, 138, 30), far, request(q[0]), request(q[1], ' stopped'), near,
      sender(-40, -162, 9), tag(-98, -112, 156, 'search_documents'), tag(68, -134, 104, 'write_note'), plate(0, 151, 80, 52, L.mcp),
      arrived(8, q[0]), refused(q[1], 8, 181, -78, '403'),
    ], { up: true });
  }
  const [far, near] = ring(id, 0, 112, 35, 27);
  const q = ['M-534 0C-440 -66 -330 -56 -220 -42S200 -36 300 -18S410 0 472 0', 'M-534 0C-440 66 -330 58 -190 56L-76 54C-31 54 -31 98 -76 98L-190 100C-280 104 -320 126 -388 148'];
  return svg(id, 0, [-1000, -166, 2000, 332], L.tools, [
    tube(id, 0, 160, 158, 42), far, request(q[0]), request(q[1], ' stopped'), near,
    sender(-544, 0, 12), tag(-338, -54, 188, 'search_documents'), tag(-338, 58, 126, 'write_note'), plate(524, 0, 72, 72, L.mcp),
    arrived(10, q[0]), refused(q[1], 10, -414, 160, '403'),
  ]);
}

// The lines come together and enter the box with the prompt. Screen readers
// skip it: it says nothing that the box does not say.
export function gather(v) {
  const height = v ? 110 : 140, n = v ? 16 : 24, half = v ? 130 : 330;
  let d = '';
  for (let i = 0; i < n; i++) {
    const s = i / (n - 1) * 2 - 1;
    d += `M${R0(half * s)} ${-height}C${R0(half * s)} ${R0(-height * .3)} ${R0(s * 12)} ${R0(-height * .62)} ${R0(s * 6)} -24`;
  }
  return `<svg class="art ${v ? 'tall' : 'wide'} gather" viewBox="${v ? -201 : -1000} ${-height} ${v ? 402 : 2000} ${height}" width="${v ? 402 : 2000}" height="${height}" aria-hidden="true"><g class="many"><path d="${d}"/></g><path class="request" d="M0 -28V0" pathLength="1"/></svg>`;
}
