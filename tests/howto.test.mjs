import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// HOW-TO > Identity setup (public/howto.js): the page is wired into the rail and the app, needs no role, renders every
// section as a foldable panel, links only to portal pages that were opened in a real browser, and its PowerShell uses
// test object names and real values (no <placeholders> to fill in), in the house style (no em dashes).
class Node {
  constructor(tag) { this.tag = tag; this.kids = []; this._text = ''; this.listeners = {}; }
  set textContent(v) { this._text = String(v); this.kids = []; }
  get textContent() { return this._text + this.kids.map(k => typeof k === 'string' ? k : k.textContent).join(''); }
  append(...k) { this.kids.push(...k); }
  replaceChildren(...k) { this.kids = k; this._text = ''; }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  all(pred, out = []) { for (const k of this.kids) if (typeof k !== 'string') { if (pred(k)) out.push(k); k.all(pred, out); } return out; }
}
globalThis.document = { createElement: tag => new Node(tag) };
const { HOWTO_VIEWS, PORTAL, MATRIX, MATRIX_HEAD, SCENARIOS, createHowtoUi } = await import('../public/howto.js');
const { VIEW_ROLES } = await import('../public/access-denied.js');

const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
const pkg = readFileSync(new URL('../package.json', import.meta.url), 'utf8');

test('HOW-TO is its own rail section and the page is wired into the app', () => {
  assert.match(html, /data-section="how-to"><span>HOW-TO<\/span>/);
  for (const v of Object.keys(HOWTO_VIEWS)) {
    assert.match(html, new RegExp(`data-view="${v}"`));
    assert.match(html, new RegExp(`<section id="${v}-panel" hidden></section>`));
  }
  assert.match(app, /\.\.\.HOWTO_VIEWS/);
  assert.match(app, /if \(HOWTO_VIEWS\[v\]\) howtoUi\[v\]\(\);/);
  assert.match(pkg, /node --check public\/howto\.js/);
});

test('HOW-TO pages need no role', () => {
  for (const v of Object.keys(HOWTO_VIEWS)) assert.equal(VIEW_ROLES[v], undefined, v);
});

test('the matrix covers every object type the owner asked about, one cell per column', () => {
  for (const name of ['Security group (assigned)', 'Security group (dynamic)', 'Role-assignable', 'Microsoft 365 group (assigned)', 'Microsoft 365 group (dynamic)', 'PIM for Groups']) {
    assert.ok(MATRIX.some(r => r[0].startsWith(name)), name);
  }
  for (const r of MATRIX) assert.equal(r.length, MATRIX_HEAD.length, r[0]);
});

test('every scenario has portal steps, PowerShell, a check and an undo, with real values only', () => {
  assert.ok(SCENARIOS.length >= 5);
  for (const s of SCENARIOS) {
    assert.ok(s.portal.length >= 3, s.id);
    for (const k of ['ps', 'check', 'undo']) assert.ok(s[k]?.length, `${s.id}.${k}`);
    const code = s.ps.split('\n').map(l => l.replace(/#.*$/, '')).join('\n');
    assert.doesNotMatch(code, /<[a-z][^>]*>/i, `${s.id}: a placeholder outside a comment`);
    for (const name of s.ps.matchAll(/-DisplayName '([^']+)'/g)) assert.match(name[1], /^e360-howto-test-/, s.id);
  }
});

test('portal links are the browser-checked Entra pages only', () => {
  for (const url of Object.values(PORTAL)) assert.match(url, /^https:\/\/entra\.microsoft\.com\/#view\//);
});

test('the page renders: every section is a headed panel (so it folds), every code block has a Copy button, no em dashes', () => {
  const panels = {};
  const ui = createHowtoUi({ root: id => (panels[id] ||= new Node('section')) });
  ui['howto-identity']();
  const page = panels['howto-identity'];
  const sections = page.all(n => typeof n.className === 'string' && n.className.split(' ').includes('panel'));
  assert.ok(sections.length >= SCENARIOS.length + 4);
  for (const p of sections) assert.equal(p.kids[0]?.tag, 'h2', 'each panel starts with its heading');
  const pres = page.all(n => n.tag === 'pre');
  const copies = page.all(n => n.tag === 'button' && /^Copy/.test(n.textContent));
  assert.equal(copies.length, pres.length);
  for (const b of copies) assert.equal(b.type, 'button');
  assert.doesNotMatch(page.textContent, /—/, 'house style: no em dashes');
});
