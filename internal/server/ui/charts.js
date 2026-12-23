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

// journey draws one message's way as postmarks, oldest first, joined by
// cancellation waves. A dashed wave had no encryption, grey postmarks are
// only claimed, and the dotted border is where the site took the message
// in.
export function journey(d) {
  const PER = 5;
  const W = 800;
  const ROW = 146;
  const hops = d.hop_list;
  const rows = Math.ceil(hops.length / PER);
  const gap = (W - 104) / (PER - 1);
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${rows * ROW - 4}`, role: 'img', 'aria-label': `The way of the message over ${hops.length} hops` });
  const at = (i) => ({ x: 52 + (i % PER) * gap, y: 44 + Math.floor(i / PER) * ROW });
  hops.forEach((h, i) => {
    const p = at(i);
    if (i > 0) {
      const cls = h.level === 'bad' ? 'bad' : h.level === 'warn' ? 'warn' : '';
      const text = h.timed ? span(h.fixed) : 'no time';
      const how = h.tls ? (h.tls.startsWith('ssl') ? 'SSL ' + h.tls.slice(3) : 'TLS ' + h.tls) : h.encrypted ? 'TLS' : h.clear ? 'in the clear' : h.with ? h.with.split(' ')[0] : '';
      // The first of a row is reached from the end of the row above.
      const wrap = i % PER === 0;
      const x0 = wrap ? 0 : p.x - gap + 32;
      const x1 = p.x - 32;
      let path = `M${x0} ${p.y}`;
      const n = Math.max(1, Math.round((x1 - x0) / 15));
      const step = (x1 - x0) / n;
      for (let k = 0; k < n; k++) path += ` q${step / 4} -7 ${step / 2} 0 t${step / 2} 0`;
      svg.append(s('path', { d: path, class: `wave ${cls} ${h.clear ? 'clear' : ''}` }, title(`${text} from ${h.from} to ${h.by}`)));
      if (!wrap) {
        svg.append(s('text', { x: (x0 + x1) / 2, y: p.y - 13, 'text-anchor': 'middle', class: `delay ${cls}` }, text),
          s('text', { x: (x0 + x1) / 2, y: p.y + 21, 'text-anchor': 'middle' }, how));
      } else {
        svg.append(s('text', { x: 0, y: p.y - 32, class: `delay ${cls}` }, text));
      }
    }
    if (h.place === 'edge' && i > 0 && i % PER !== 0) {
      const x = p.x - 40;
      svg.append(s('line', { x1: x, x2: x, y1: p.y - 40, y2: p.y + 80, class: 'border-line' }),
        s('text', { x: x - 5, y: p.y + 78, 'text-anchor': 'end', class: 'border-text' }, 'came in here'));
    }
  });
  hops.forEach((h, i) => {
    const p = at(i);
    const t = zero(h.time) ? null : h.time;
    const host = h.by || 'unnamed';
    const dot = /[a-z]/i.test(host) && !host.includes(':') ? host.indexOf('.') : -1;
    svg.append(s('g', { class: `mark ${h.place} ${h.flags.includes('forged-hop') ? 'bad' : ''}` }, title(`Hop ${h.n}: ${host}`),
      s('circle', { cx: p.x, cy: p.y, r: 29, class: 'ring' }), s('circle', { cx: p.x, cy: p.y, r: 24.5, class: 'ring2' }),
      s('text', { x: p.x, y: p.y + (t ? 2 : 5), 'text-anchor': 'middle', class: 'clock' }, t ? t.slice(11, 16) : '?'),
      t ? s('text', { x: p.x, y: p.y + 14, 'text-anchor': 'middle', class: 'secs' }, ':' + t.slice(17, 19)) : null,
      s('text', { x: p.x, y: p.y + 47, 'text-anchor': 'middle', class: 'host' }, clip(dot > 0 ? host.slice(0, dot) : host, 18)),
      dot > 0 ? s('text', { x: p.x, y: p.y + 62, 'text-anchor': 'middle' }, clip(host.slice(dot + 1), 20)) : null));
  });
  return svg;
}

// parts is one bar of the message's whole time, cut at each hop.
export function parts(d) {
  const hops = d.hop_list.filter((h) => h.timed && h.fixed > 0);
  const total = hops.reduce((a, h) => a + h.fixed, 0);
  if (!total) return null;
  const W = 800;
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} 44`, role: 'img', 'aria-label': 'Where the time went' });
  let x = 0;
  hops.forEach((h, i) => {
    const w = (h.fixed / total) * W;
    const slow = h.flags.includes('slow-leg');
    svg.append(s('g', {}, title(`${span(h.fixed)} to ${h.by}`), s('rect', { x, y: 0, width: w, height: 24, class: `part ${slow ? 'warn' : i % 2 ? 'alt' : ''}` }),
      w > 74 ? s('text', { x: x + 8, y: 16, class: 'part-text' }, span(h.fixed)) : null,
      w > 110 ? s('text', { x: x + 1, y: 39 }, clip('to ' + h.by, Math.floor(w / 6.4))) : null));
    x += w;
  });
  return svg;
}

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

// mini is a message's path as dots, the gaps as long as the waits.
export function mini(path) {
  const svg = s('svg', { class: 'mini', viewBox: '0 0 330 14', preserveAspectRatio: 'xMinYMid meet', 'aria-hidden': 'true' });
  const shown = path.slice(0, 24);
  const w = shown.map((p, i) => (i ? 8 + 34 * logPos(p.delay, 3600) : 0));
  const sum = w.reduce((a, b) => a + b, 0);
  const k = Math.min(1.6, 318 / Math.max(1, sum));
  let x = 5;
  const dots = [];
  shown.forEach((p, i) => {
    const x1 = x + w[i] * k;
    if (i) svg.append(s('line', { x1: x, x2: x1, y1: 7, y2: 7, class: p.level === 'info' ? '' : p.level }));
    x = x1;
    dots.push(s('circle', { cx: x, cy: 7, r: 3.4, class: p.place || '' }));
  });
  svg.append(...dots);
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
