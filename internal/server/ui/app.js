// relaytrace panel: hash-routed pages over the JSON API, redrawn when the
// server says a mailbox changed.
import { journey, parts, arrivals, mini, spread, span } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  boxes: [],
  cid: sessionStorage.getItem('relaytrace.mailbox') || '',
  view: null,
  viewKey: '',
  checks: null,
  mailUI: { q: '', level: '', shown: 200, scroll: 0 },
  legUI: { q: '', show: '' },
  relayUI: { place: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.boxes.find((c) => c.id === state.cid) || null;

function setCount(id, text, cls) {
  const el = $(`#n-${id}`);
  if (!el) return;
  el.textContent = text;
  el.className = cls || '';
}

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/mailboxes/${c.id}`);
  state.viewKey = key;
  const v = state.view;
  setCount('messages', num(v.summary.messages));
  setCount('relays', num(v.relays.length));
  setCount('legs', num(v.legs.length));
  setCount('findings', num(v.findings.length), v.summary.bad ? 'bad' : '');
  return v;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun) => `${num(n)} ${noun}${n === 1 ? '' : 's'}`;
const zero = (iso) => !iso || iso.startsWith('0001');
const day = (iso) => (zero(iso) ? '–' : iso.slice(0, 10));
const clock = (iso) => (zero(iso) ? '–' : iso.slice(11, 19));
const when = (iso) => (zero(iso) ? '–' : `${day(iso)} ${clock(iso)} UTC`);
const share = (n, of) => (of ? `${Math.floor((100 * n) / of)}%` : '–');
const tlsName = (v) => (v.startsWith('ssl') ? 'SSL ' + v.slice(3) : 'TLS ' + v);

function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('header', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', {}, right) : null);
}

function noMailbox() {
  setNav('');
  show(head('No mail yet', 'Load a file on the mailboxes page, or start relaytrace with one.'),
    h('p', {}, h('a', { class: 'btn', href: '#/mailboxes' }, 'Go to mailboxes')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');

const messageHref = (id) => `#/messages/${encodeURIComponent(id)}`;
const td = (content, cls) => h('td', { class: cls || '' }, content);

function table(cols, rows) {
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.')))));
}

function kv(list) {
  return h('dl', { class: 'kv' }, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function seg(options, on, set) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function subjectOf(f) {
  switch (f.kind) {
    case 'message': return h('a', { href: messageHref(f.ref) }, f.subject);
    case 'relay': return h('a', { href: '#/relays', class: 'mono' }, f.subject);
    case 'leg': return h('span', { class: 'mono' }, f.subject.replace(' > ', ' → '));
    default: return h('span', { class: 'mono' }, f.subject);
  }
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('div', {}, subjectOf(f)), h('div', { class: 'muted small' }, f.detail)))));
}

const VERDICT = { bad: 'Some of this mail is not what it claims to be, or goes in circles', warn: 'Needs attention', '': 'Nothing out of place' };

// --- Overview --------------------------------------------------------------------
async function overviewPage() {
  const v = await view();
  if (!v) return noMailbox();
  setNav('overview');
  const sm = v.summary;
  const worst = sm.bad ? 'bad' : sm.warn ? 'warn' : '';
  // One of each kind first, so that one noisy check does not fill the list.
  const kinds = new Set();
  const top = v.findings.filter((f) => !kinds.has(f.code) && kinds.add(f.code)).slice(0, 6);
  const waits = v.relays.filter((r) => r.held && r.max >= 1).sort((a, b) => b.p95 - a.p95).slice(0, 7);
  const longest = Math.max(1, ...waits.map((r) => r.max));
  const off = v.relays.filter((r) => r.clock);
  show(head(v.info.name, zero(sm.start) ? 'No message here has a time that can be read.' : `${when(sm.start)} to ${day(sm.start) === day(sm.end) ? clock(sm.end) : when(sm.end)}${v.info.live ? ' · still arriving' : ''}`),
    h('div', { class: `verdict ${worst}` }, VERDICT[worst], h('span', {}, `${num(sm.bad)} serious, ${plural(sm.warn, 'warning')}, ${plural(sm.info, 'note')}`), h('a', { href: '#/findings' }, 'All findings')),
    h('dl', { class: 'stats' }, [
      ['Messages', num(sm.messages)], ['Relays', num(sm.relays)], ['Half took at most', span(sm.median)], ['95% at most', span(sm.p95)], ['The longest', span(sm.max), sm.max > 1800 ? 'warn' : ''],
      ['Public hops in the clear', sm.public ? `${num(sm.clear)} of ${num(sm.public)}` : '–', sm.clear ? 'warn' : ''],
    ].map(([k, x, cls]) => h('div', { class: cls || '' }, h('dt', {}, k), h('dd', {}, x)))),
    h('section', {}, h('h2', {}, 'How long each message took'), arrivals(v.messages, messageHref),
      sm.listed < sm.messages ? h('p', { class: 'muted small' }, `The newest ${num(sm.listed)} of ${num(sm.messages)} messages.`) : null),
    h('section', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Worst findings'), findingList(top)),
      h('div', {}, h('h2', {}, 'Where mail waits'),
        table([{ label: 'Relay' }, { label: 'Half and longest' }, { label: '95%', num: true }], waits.map((r) => h('tr', {}, td(r.host, 'host'), td(spread(r.median, r.max, longest, r.slow > 0)), td(span(r.p95), 'num')))),
        off.length ? [h('h2', { class: 'gap' }, 'Clocks that are off'), h('p', {}, off.map((r, i) => [i ? ', ' : '', h('span', { class: 'mono' }, r.host), ' is ', h('strong', {}, `${span(Math.abs(r.clock))} ${r.clock > 0 ? 'ahead' : 'behind'}`)]), '. Delays are shown with this put right.')] : null)));
}

// --- Messages ----------------------------------------------------------------------
async function messagesPage(id, keep) {
  const v = await view();
  if (!v) return noMailbox();
  setNav('messages');
  await checks();
  const ui = state.mailUI;
  const list = h('ol', {});
  const count = h('span', { class: 'muted small' });
  const open = id || (v.messages[0] || {}).id;
  const draw = () => {
    const q = ui.q.trim().toLowerCase();
    const hits = v.messages.filter((m) => (!ui.level || (ui.level === 'any' ? m.level === 'bad' || m.level === 'warn' : m.level === ui.level)) &&
      (!q || [m.id, m.subject, m.from, m.to, m.entry, ...m.flags, ...m.path.map((p) => p.host)].some((x) => x.toLowerCase().includes(q))));
    count.textContent = plural(hits.length, 'message');
    list.replaceChildren(...hits.slice(0, ui.shown).map((m) => h('li', {}, h('a', { href: messageHref(m.id), 'aria-current': m.id === open ? 'true' : null },
      h('div', { class: 'row' }, h('span', { class: 'subject' }, m.subject || '(no subject)'), h('span', { class: `took ${m.level === 'info' ? '' : m.level}` }, m.hops ? span(m.total) : '–')),
      h('div', { class: 'row small muted' }, h('span', {}, m.from || 'no sender'), h('span', {}, zero(m.end) ? '' : m.end.slice(11, 16))),
      m.path.length ? mini(m.path) : null))),
    ...(hits.length > ui.shown ? [h('li', {}, h('a', { href: '#', onclick: (e) => { e.preventDefault(); ui.shown += 200; draw(); } }, 'Show more'))] : []));
  };
  const input = h('input', { type: 'search', value: ui.q, placeholder: 'Subject, address, host or finding', 'aria-label': 'Search messages' });
  input.addEventListener('input', () => { ui.q = input.value; ui.shown = 200; draw(); });
  list.addEventListener('scroll', () => { ui.scroll = list.scrollTop; });
  const letter = h('div', { class: 'letter' });
  const levels = h('div', {});
  const drawLevels = () => levels.replaceChildren(seg([['', 'All'], ['any', 'With trouble'], ['bad', 'Serious']], ui.level, (k) => { ui.level = k; drawLevels(); draw(); }));
  drawLevels();
  draw();
  if (open) {
    const d = await api(`/api/mailboxes/${state.cid}/message?id=${encodeURIComponent(open)}`).catch((e) => { if (e instanceof Unauthorized) throw e; return null; });
    letter.append(...(d ? letterOf(d) : [h('p', { class: 'muted' }, 'No such message in this mailbox.')]));
  }
  const scroll = keep ? ui.scroll : 0;
  show(h('div', { class: 'mail' }, h('div', { class: 'inbox' }, h('div', { class: 'bar' }, input, levels, count), list), letter));
  list.scrollTop = scroll;
}

const PLACE = { ours: 'our relay', edge: 'came in here', claimed: 'only claimed' };

function letterOf(d) {
  const bar = parts(d);
  return [
    h('h1', {}, d.subject || '(no subject)'),
    h('p', { class: 'sub' }, `${d.from || 'no sender'} to ${d.to || 'nobody named'}`),
    d.hop_list.length ? h('section', {}, journey(d)) : null,
    bar ? h('section', {}, h('h2', {}, `Where the ${span(d.total)} went`), bar) : null,
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)),
    h('section', {}, h('h2', {}, 'Message'), kv([
      ['Dated', when(d.date)], ['Arrived', when(d.end)], ['Came in from', h('span', { class: 'mono' }, d.entry || '–')],
      ['Message-ID', h('span', { class: 'mono' }, d.message_id || '–')], d.dmarc ? ['DMARC', 'passed, says our relay'] : null, ['Read from', d.source], ['Number', d.id],
    ])),
    d.hop_list.length ? h('section', {}, h('h2', {}, 'Received lines, oldest first'), h('ol', { class: 'hops' }, d.hop_list.map(hopOf))) : null,
  ].filter(Boolean);
}

function hopOf(x) {
  const from = x.from ? `${x.from}${x.ip && x.ip !== x.from ? ` [${x.ip}]` : ''}` : 'itself';
  const how = [x.with, x.tls ? tlsName(x.tls) : '', x.auth ? 'logged in' : ''].filter(Boolean).join(', ');
  return h('li', { class: x.place }, h('span', { class: 'n' }, x.n), h('div', {},
    h('div', {}, h('span', { class: 'mono' }, x.by || 'unnamed host'), ' took it from ', h('span', { class: 'mono' }, from),
      x.place && x.place !== 'ours' ? h('span', { class: `tag ${x.place}` }, PLACE[x.place]) : null,
      x.flags.map((f) => h('span', { class: `tag ${checkFor(f).level}` }, f))),
    h('div', { class: 'muted small' }, [when(x.time), how, x.helo && x.helo !== x.from && x.helo !== x.ip ? `calls itself ${x.helo}` : '',
      x.timed ? `${span(x.fixed)} after the hop before${Math.abs(x.fixed - x.delay) >= 1 ? ` (stamped ${span(x.delay)})` : ''}` : ''].filter(Boolean).join(' · ')),
    h('details', {}, h('summary', {}, 'The line'), h('pre', {}, x.raw))));
}

// --- Relays ------------------------------------------------------------------------
async function relaysPage() {
  const v = await view();
  if (!v) return noMailbox();
  setNav('relays');
  const ui = state.relayUI;
  const placed = v.relays.some((r) => r.place);
  const list = v.relays.filter((r) => !ui.place || r.place === ui.place);
  const top = Math.max(1, ...v.relays.map((r) => r.max));
  show(head('Relays', 'Every server that stamped a message. Held is the time from a relay\'s stamp to the next one\'s, so it includes waiting in its queue and the next server\'s delay in taking the message.'),
    placed ? h('div', { class: 'bar' }, seg([['', 'All'], ['ours', 'Ours'], ['claimed', 'Others']], ui.place, (k) => { ui.place = k; route(true); })) : null,
    table([{ label: 'Relay' }, { label: 'Messages', num: true }, { label: 'In over TLS', num: true }, { label: 'Held: half and longest' }, { label: 'Half', num: true }, { label: '95%', num: true }, { label: 'Longest', num: true }, { label: 'Clock' }, { label: 'Worst' }],
      list.map((r) => h('tr', {},
        td([r.host, r.place === 'ours' ? h('span', { class: 'tag edge' }, 'ours') : null], 'host'), td(num(r.messages), 'num'), td(share(r.secure, r.in), 'num'),
        td(r.held ? spread(r.median, r.max, top, r.slow > 0) : h('span', { class: 'muted' }, 'not timed')),
        td(r.held ? span(r.median) : '–', 'num'), td(r.held ? span(r.p95) : '–', 'num'), td(r.held ? span(r.max) : '–', 'num'),
        td(r.clock ? h('span', { class: 'warn-text' }, `${span(Math.abs(r.clock))} ${r.clock > 0 ? 'ahead' : 'behind'}`) : h('span', { class: 'muted' }, 'fine')), td(level(r.level))))));
}

// --- Legs --------------------------------------------------------------------------
async function legsPage() {
  const v = await view();
  if (!v) return noMailbox();
  setNav('legs');
  const ui = state.legUI;
  const body = h('div', {});
  const top = Math.max(1, ...v.legs.map((l) => l.max));
  const draw = () => {
    const q = ui.q.trim().toLowerCase();
    const list = v.legs.filter((l) => (!q || l.id.includes(q)) && (!ui.show || (ui.show === 'clear' ? l.clear : ui.show === 'slow' ? l.slow : l.flags.includes('weak-tls'))));
    body.replaceChildren(table([{ label: 'From' }, { label: 'To' }, { label: 'Messages', num: true }, { label: 'Encryption' }, { label: 'Half and longest' }, { label: 'Longest', num: true }, { label: 'Worst' }],
      list.slice(0, 500).map((l) => h('tr', {}, td(l.from, 'host'), td(l.to, 'host'), td(num(l.messages), 'num'),
        td(l.clear ? h('span', { class: 'warn-text' }, l.clear === l.messages ? 'none' : `none for ${num(l.clear)}`) : l.tls.length ? h('span', { class: l.flags.includes('weak-tls') ? 'warn-text' : '' }, l.tls.map(tlsName).join(', ')) : l.secure ? 'TLS' : h('span', { class: 'muted' }, 'not needed')),
        td(l.timed ? spread(l.median, l.max, top, l.slow > 0) : h('span', { class: 'muted' }, 'first hop')), td(l.timed ? span(l.max) : '–', 'num'), td(level(l.level))))));
  };
  const input = h('input', { type: 'search', value: ui.q, placeholder: 'Host', 'aria-label': 'Search hosts' });
  input.addEventListener('input', () => { ui.q = input.value; draw(); });
  const filters = h('div', {});
  const drawFilters = () => filters.replaceChildren(seg([['', 'All'], ['slow', 'Slow'], ['clear', 'In the clear'], ['weak', 'Old TLS']], ui.show, (k) => { ui.show = k; drawFilters(); draw(); }));
  drawFilters();
  draw();
  show(head('Legs', 'Each pair of hosts mail passed between, how it was carried and how long it took. A leg from a relay to itself is a filter or program on the same machine.'), h('div', { class: 'bar' }, input, filters), body);
}

// --- Findings ----------------------------------------------------------------------
async function findingsPage() {
  const v = await view();
  if (!v) return noMailbox();
  setNav('findings');
  await checks();
  const ui = state.findUI;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  show(head('Findings', state.meta.policy ? 'Checked against the policy in force.' : 'Checked without a policy: relaytrace cannot tell your relays from others, so forged lines and spoofed senders go unseen.'),
    h('div', { class: 'bar' }, seg([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(v.summary.bad)}`], ['warn', `Warnings ${num(v.summary.warn)}`], ['info', `Notes ${num(v.summary.info)}`]], ui.level, (k) => { ui.level = k; route(true); })),
    list.length ? list.map((f) => {
      const key = f.code + ' ' + f.ref;
      const c = checkFor(f.code);
      const el = h('details', { class: 'finding', open: ui.open.has(key) },
        h('summary', {}, level(f.level), h('div', {}, h('strong', {}, f.title), ' · ', h('span', { class: 'mono small' }, f.kind === 'message' ? '' : f.subject.replace(' > ', ' → ')), f.kind === 'message' ? h('span', {}, f.subject) : null, h('div', { class: 'muted small' }, f.detail)),
          h('span', { class: 'muted small' }, plural(f.count, 'message'))),
        h('div', { class: 'more' }, h('p', {}, c.why), h('p', {}, h('strong', {}, 'What to do. '), c.fix),
          f.messages.length ? h('p', {}, 'Messages: ', f.messages.map((id, i) => [i ? ', ' : '', h('a', { href: messageHref(id) }, id)]), f.count > f.messages.length ? ` and ${num(f.count - f.messages.length)} more` : '') : null,
          h('p', { class: 'muted small mono' }, f.code)));
      el.addEventListener('toggle', () => (el.open ? ui.open.add(key) : ui.open.delete(key)));
      return el;
    }) : h('p', { class: 'muted' }, 'Nothing at this level.'));
}

// --- Policy --------------------------------------------------------------------------
async function policyPage() {
  setNav('policy');
  const p = await api('/api/policy');
  const text = h('textarea', { rows: 14, spellcheck: 'false', 'aria-label': 'Policy text' });
  text.value = state.checkText || p.text;
  const result = h('div', {});
  const tell = () => {
    const r = state.checkResult;
    result.replaceChildren(...(!r ? [] : r.ok ? [h('p', {}, `Reads well: ${plural(r.policy.relays.length, 'relay')}, ${plural(r.policy.networks.length, 'network')}, ${plural(r.policy.domains.length, 'domain')}. Save it to a file and start relaytrace with -policy.`)] : [h('p', { class: 'bad-text' }, r.error)]));
  };
  tell();
  const check = async () => {
    state.checkText = text.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: text.value }).catch((e) => ({ ok: false, error: e.message }));
    tell();
  };
  const draft = async () => {
    const d = await api(`/api/mailboxes/${state.cid}/learn`);
    text.value = d.text;
    await check();
  };
  show(head('Policy', p.policy ? `In force: ${p.policy.source}. Lines written by the relays it names are trusted; every line below them is only claimed.` : 'No policy in force. With one, relaytrace knows your relays, and can tell what they wrote from what a sender made up.'),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Try a policy'), text, h('div', { class: 'bar gap' }, h('button', { class: 'btn primary', onclick: check }, 'Check it'), current() ? h('button', { class: 'btn', onclick: draft }, 'Draft one from this mailbox') : null), result),
      h('div', {}, h('h2', {}, 'Statements'), table([{ label: 'Statement' }, { label: 'Meaning' }], [
        ['relay HOST...', 'the site\'s own mail servers; *.example.com covers all below'], ['network CIDR...', 'the site\'s own addresses'], ['domain NAME...', 'domains the site sends for'],
        ['cleartext HOST...', 'hosts that may do without TLS'], ['max-delay 5m', 'the longest one hop may take'], ['max-total 30m', 'the longest a message may take'], ['max-skew 30s', 'how far a clock may be off'], ['max-hops 15', 'the most hops'], ['min-tls 1.2', 'the oldest TLS version accepted'],
      ].map(([a, b]) => h('tr', {}, td(h('code', {}, a)), td(b)))))));
}

// --- Mailboxes --------------------------------------------------------------------------
async function mailboxesPage() {
  setNav('mailboxes');
  await refreshBoxes();
  const statusLine = h('p', { class: 'muted' });
  const input = h('input', { type: 'file', 'aria-label': 'Mail file' });
  const drop = h('label', { class: 'drop' }, 'Drop an .eml or mbox file here, or click to choose one.', input);
  const upload = async (file) => {
    if (!file) return;
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const c = await api(`/api/mailboxes?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      await refreshBoxes();
      pick(c.id);
      location.hash = '#/overview';
    } catch (e) {
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });
  show(head('Mailboxes', 'What this panel has read. Reports carry the summary, the relays and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Messages', num: true }, { label: 'State' }, { label: 'Report' }], state.boxes.map((c) => h('tr', {},
      td([h('a', { href: '#/overview', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]), td(c.format || '–'), td(num(c.messages), 'num'),
      td(c.live ? 'still arriving' : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, c.skipped ? `read, ${plural(c.skipped, 'file')} skipped` : 'read')),
      td(h('div', { class: 'actions' }, [['markdown', 'Markdown'], ['json', 'JSON'], ['table', 'Text']].map(([f, label]) => h('a', { class: 'btn small', href: withToken(`/api/mailboxes/${c.id}/report?format=${f}`) }, label))))))),
    h('section', {}, h('h2', {}, 'Add mail'), state.meta.uploads ? [drop, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `relaytrace ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'Every mail server puts a Received line on top of a message it takes in. Read from the bottom up, they tell the way the message went. relaytrace reads them, works out how long each hop took and points out what does not fit.'),
      h('h2', {}, 'What can be trusted'),
      h('p', {}, 'A server can only vouch for its own line. The ones below it came with the message, and a sender can write anything there. With a policy that names your relays, relaytrace marks the line where the message came in from outside; everything before it is only claimed and drawn in grey.'),
      h('h2', {}, 'Clocks'),
      h('p', {}, 'Each line is stamped with the clock of the server that wrote it. When mail through a relay keeps arriving before it was sent, its clock is off; relaytrace estimates by how much and corrects every delay for it. A clock that is only a little off, or seen in fewer than three messages, is left alone.'),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'Headers tell who writes to whom and about what. relaytrace keeps them in this process, never keeps a body, and listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')),
    h('section', {}, h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, td(level(c.level)), td([h('strong', {}, c.title), ' ', h('span', { class: 'mono small muted' }, c.code), c.policy ? h('span', { class: 'tag' }, 'needs a policy') : null, h('div', { class: 'muted' }, c.why)])))))));
}

// --- token prompt -----------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('relaytrace.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('relaytrace.mailbox', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#box-pick');
  sel.replaceChildren(...(state.boxes.length
    ? state.boxes.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no mailbox')]));
}

$('#box-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path] = (location.hash || '#/overview').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'messages': await messagesPage(arg, keep); break;
      case 'relays': await relaysPage(); break;
      case 'legs': await legsPage(); break;
      case 'findings': await findingsPage(); break;
      case 'policy': await policyPage(); break;
      case 'mailboxes': await mailboxesPage(); break;
      case 'about': await aboutPage(); break;
      default: await overviewPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

let lastPage = location.hash.split('/')[1];
window.addEventListener('hashchange', () => {
  // Opening another message leaves the list where it is.
  const name = location.hash.split('/')[1];
  route(name === 'messages' && lastPage === name);
  if (name !== lastPage) { page.focus({ preventScroll: true }); window.scrollTo(0, 0); }
  lastPage = name;
});

async function refreshBoxes() {
  state.boxes = await api('/api/mailboxes');
  if (!current() && state.boxes.length) state.cid = state.boxes[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onBoxes(list) {
  const before = current();
  state.boxes = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a mailbox grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onBoxes(JSON.parse(e.data)); });
  es.addEventListener('mailboxes', (e) => onBoxes(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('relaytrace.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('relaytrace.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach relaytrace', e.message));
    return;
  }
  state.boxes = state.meta.mailboxes;
  if (!current() && state.boxes.length) state.cid = state.boxes[0].id;
  renderPicker();
  stream();
  route();
}

boot();
