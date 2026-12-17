// Runs the Desk page's inline script against a tiny fake DOM. Input (stdin JSON): {html, url, me, desk, presence, steps:[js]}.
// Output: {url, results:[...], stage, copied, ...} so tests can drive the real page logic without a browser.
const vm = require('vm');
const cfg = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const src = cfg.html.match(/<script>([\s\S]*?)<\/script>/g).map(x => x.slice(8, -9)).find(x => x.includes('var FKEY'))
  .replace(/__TZ__/g, 'UTC').replace(/__COORD__/g, 'Coord').replace(/__ORG__/g, 'Org').replace(/__APP_VERSION__/g, '1');
const els = {};
const el = id => (els[id] = els[id] || mk(id));
function mk(id) {
  const cls = new Set(['collapsed'].filter(() => id === 'presence'));
  const attrs = {};
  return {id, innerHTML: '', textContent: '', value: '', disabled: false, style: {}, dataset: {}, onclick: null, className: '',
    classList: {add: c => cls.add(c), remove: c => cls.delete(c), contains: c => cls.has(c), toggle: (c, on) => { (on === undefined ? !cls.has(c) : on) ? cls.add(c) : cls.delete(c); }},
    setAttribute: (k, v) => { attrs[k] = String(v); }, getAttribute: k => attrs[k], hasAttribute: k => k in attrs,
    addEventListener() {}, querySelectorAll: () => [], appendChild() {}, removeChild() {}, select() {}, focus() {}, scrollIntoView() {}};
}
const loc = {href: '', pathname: '', search: '', hash: '', origin: 'https://desk.example'};
function setLoc(u) { const x = new URL(u, 'https://desk.example'); loc.href = x.href; loc.pathname = x.pathname; loc.search = x.search; loc.hash = x.hash; }
setLoc(cfg.url || '/desk');
const store = {};
const copied = [];
const respond = (j) => Promise.resolve({ok: true, json: () => Promise.resolve(j)});
const ctx = {
  console, URL, URLSearchParams, JSON, Promise, Date, Math, Object, Array, String, decodeURIComponent, encodeURIComponent,
  location: loc, history: {replaceState: (_a, _b, u) => setLoc(u)},
  localStorage: {getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; }},
  navigator: {clipboard: {writeText: t => { copied.push(t); return Promise.resolve(); }}},
  document: {getElementById: id => el(id), querySelectorAll: () => [], querySelector: () => null, addEventListener() {},
    createElement: () => mk('x'), body: {appendChild() {}, removeChild() {}}, execCommand: () => false},
  fetch: u => String(u).startsWith('/api/me') ? respond(cfg.me) : String(u).startsWith('/api/presence') ? respond(cfg.presence || {people: {}, devices: {}}) : respond(cfg.desk),
  setInterval() {}, setTimeout: () => 0, clearTimeout() {},
};
ctx.window = ctx; ctx.window.scrollTo = () => {}; ctx.window.addEventListener = () => {};
vm.createContext(ctx);
vm.runInContext(src, ctx);
const tick = () => new Promise(r => setImmediate(r));
(async () => {
  for (let i = 0; i < 5; i++) await tick();
  const results = [];
  for (const s of cfg.steps || []) { results.push(vm.runInContext(s, ctx)); for (let i = 0; i < 3; i++) await tick(); }
  const out = {url: loc.pathname + loc.search, results, stage: el('stage').innerHTML, h1: el('h1').textContent + el('h1').innerHTML,
    copied, backShown: el('backbar').className, copyall: el('copyall').textContent, q: el('q').value, presenceCollapsed: el('presence').classList.contains('collapsed'), store};
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
