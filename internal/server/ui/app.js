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
