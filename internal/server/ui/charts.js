// Charts for the relaytrace panel, drawn as SVG with classes only: the
// page's Content Security Policy allows no inline style.
const NS = 'http://www.w3.org/2000/svg';

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v != null && v !== false) el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k != null && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const title = (t) => s('title', {}, t);
const clip = (t, n) => (t.length > n ? t.slice(0, n - 1) + '…' : t);

export function span(sec) {
  if (sec < 0) return '-' + span(-sec);
  sec = Math.round(sec);
  const two = (a, ua, b, ub) => (b ? `${a}${ua} ${b}${ub}` : `${a}${ua}`);
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return two(Math.floor(sec / 60), 'm', sec % 60, 's');
  if (sec < 172800) return two(Math.floor(sec / 3600), 'h', Math.floor((sec % 3600) / 60), 'm');
  return two(Math.floor(sec / 86400), 'd', Math.floor((sec % 86400) / 3600), 'h');
}

// logPos places a time between 0 and 1: a second at the left, and top at
// the right.
const logPos = (sec, top) => Math.min(1, Math.log10(1 + Math.max(0, sec)) / Math.log10(1 + top));

const zero = (iso) => !iso || iso.startsWith('0001');

const STEPS = [[1, '1s'], [10, '10s'], [60, '1m'], [600, '10m'], [3600, '1h'], [36000, '10h'], [86400, '1d'], [864000, '10d']];

// arrivals puts every message at the time it arrived and the time it
// took, on a scale where each step up is about ten times longer.
export function arrivals(messages, href) {
  const W = 1160;
  const H = 270;
  const L = 40;
  const B = 24;
  const list = messages.filter((m) => !zero(m.end));
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Time each message took, by arrival' });
  if (!list.length) return svg;
  const times = list.map((m) => Date.parse(m.end));
  const t0 = Math.min(...times);
  const t1 = Math.max(...times, t0 + 60000);
  const top = Math.max(60, ...list.map((m) => m.total)) * 1.3;
  const X = (t) => L + 8 + ((t - t0) / (t1 - t0)) * (W - L - 18);
  const Y = (v) => H - B - 8 - logPos(v, top) * (H - B - 18);
  for (const [v, label] of STEPS) {
    if (v > top) break;
    svg.append(s('line', { x1: L, x2: W, y1: Y(v), y2: Y(v), class: 'grid' }), s('text', { x: L - 8, y: Y(v) + 4, 'text-anchor': 'end' }, label));
  }
  const long = t1 - t0 > 2 * 86400000;
  for (let i = 0; i <= 6; i++) {
    const t = t0 + ((t1 - t0) * i) / 6;
    const iso = new Date(t).toISOString();
    svg.append(s('text', { x: X(t), y: H - 2, 'text-anchor': i === 0 ? 'start' : i === 6 ? 'end' : 'middle' }, long ? iso.slice(5, 10) : iso.slice(11, 16)));
  }
  const rank = { bad: 2, warn: 1 };
  for (const m of [...list].sort((a, b) => (rank[a.level] || 0) - (rank[b.level] || 0))) {
    svg.append(s('a', { href: href(m.id) }, s('circle', { cx: X(Date.parse(m.end)), cy: Y(m.total), r: m.level === 'bad' ? 5.5 : 4.5, class: `dot ${m.level}` }, title(`${m.subject || m.id}\n${span(m.total)} over ${m.hops} hops`))));
  }
  return svg;
}

// spread shows half, and the longest, of the times in a row on one scale
// for the whole table.
export function spread(median, max, top, slow) {
  const X = (v) => 5 + logPos(v, top) * 180;
  return s('svg', { class: 'spread', viewBox: '0 0 190 18', role: 'img', 'aria-label': `half within ${span(median)}, the longest ${span(max)}` },
    title(`half within ${span(median)}, the longest ${span(max)}`),
    s('line', { x1: 5, x2: 185, y1: 9, y2: 9, class: 'rail' }), s('line', { x1: 5, x2: Math.max(5.1, X(max)), y1: 9, y2: 9, class: `range ${slow ? 'warn' : ''}` }),
    s('line', { x1: X(median), x2: X(median), y1: 2, y2: 16, class: 'mid' }));
}
