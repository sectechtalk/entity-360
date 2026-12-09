// NEW HIRE > Feature requests: any signed-in person files an r360 ticket; failures keep the text and say why.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileTicket, feedbackConfig, validateTicket } from '../server/feedback.mjs';
import { createFeedbackUi, loadFailText, DRAFT_STORE, FEEDBACK_TITLE, WIDGET_PATH } from '../public/feedback.js';
import { roleForPath } from '../server/authflow.mjs';
import { VIEW_ROLES } from '../public/access-denied.js';
const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

const SCOPE = 'api://22222222-2222-4222-8222-222222222222/Tickets.Create';
const config = feedbackConfig({ R360_URL: 'http://localhost:3660/', R360_TICKETS_SCOPE: SCOPE });
const good = { kind: 'feature', title: 'Export the Exchange tab', summary: 'Auditors want the roles in a spreadsheet', description: 'A CSV export button on Access > Exchange & Purview.', page: 'INVESTIGATE > Access' };

test('config: needs both settings; URL is trimmed', () => {
  assert.deepEqual(config, { configured: true, url: 'http://localhost:3660', scope: SCOPE, r360Requests: 'http://localhost:3660/#requests' });
  assert.equal(feedbackConfig({}).configured, false);
  assert.equal(feedbackConfig({ R360_URL: 'http://localhost:3660/x', R360_TICKETS_SCOPE: SCOPE }).configured, false);
});

test('files with the person\'s token for r360 and returns the R360-CHG number; the token stays on the server', async () => {
  let seen;
  const r = await fileTicket(good, { config, getToken: async s => { assert.equal(s, SCOPE); return 'TOKEN'; }, fetcher: async (url, init) => { seen = { url, init }; return { ok: true, status: 200, json: async () => ({ ok: true, changeNumber: 'R360-CHG-71', number: 71 }) }; } });
  assert.equal(seen.url, 'http://localhost:3660/api/tickets');
  assert.equal(seen.init.headers.Authorization, 'Bearer TOKEN');
  assert.deepEqual(JSON.parse(seen.init.body), good);
  assert.equal(r.status, 'filed'); assert.equal(r.changeNumber, 'R360-CHG-71');
  assert.equal(JSON.stringify(r).includes('TOKEN'), false);
});

test('r360 down, slow, or erroring: a plain message, never a thrown error', async () => {
  const down = await fileTicket(good, { config, getToken: async () => 'T', fetcher: async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }); } });
  assert.equal(down.status, 'unreachable'); assert.match(down.message, /could not be reached at http:\/\/localhost:3660.*still here/);
  const slow = await fileTicket(good, { config, getToken: async () => 'T', fetcher: async () => { throw Object.assign(new Error('t'), { name: 'TimeoutError' }); } });
  assert.match(slow.message, /did not answer within 20 seconds/);
  const err = await fileTicket(good, { config, getToken: async () => 'T', fetcher: async () => ({ ok: false, status: 502, json: async () => ({ ok: false, message: 'GitHub is down.' }) }) });
  assert.equal(err.status, 'unreachable'); assert.match(err.message, /GitHub is down\./);
  const refused = await fileTicket(good, { config, getToken: async () => 'T', fetcher: async () => ({ ok: false, status: 403, json: async () => ({ message: 'The token does not carry the Tickets.Create permission.' }) }) });
  assert.equal(refused.status, 'refused');
  const paths = [];
  const old = await fileTicket(good, { config, getToken: async () => 'T', fetcher: async url => { paths.push(url); return url.endsWith('/api/tickets') ? { ok: false, status: 404, json: async () => ({ error: 'Not found' }) } : { ok: true, status: 200, json: async () => ({ ok: true, changeNumber: 'R360-CHG-72' }) }; } });
  assert.deepEqual(paths, ['http://localhost:3660/api/tickets', 'http://localhost:3660/api/e360/tickets']);
  assert.equal(old.status, 'filed');
});

test('not set up, no token, or bad input: says what to do, and never calls r360', async () => {
  let called = false;
  const fetcher = async () => { called = true; };
  assert.match((await fileTicket(good, { config: feedbackConfig({}), getToken: async () => 'T', fetcher })).message, /Set-R360E360Tickets\.ps1 -Apply/);
  assert.equal((await fileTicket(good, { config, getToken: async () => { throw Object.assign(new Error('x'), { errorCode: 'invalid_grant' }); }, fetcher })).status, 'notConnected');
  assert.equal((await fileTicket({ kind: 'idea', title: 'x', description: 'y' }, { config, getToken: async () => 'T', fetcher })).status, 'invalid');
  assert.match((await fileTicket({ ...good, summary: 's'.repeat(301) }, { config, getToken: async () => 'T', fetcher })).message, /Short description must be at most 300/);
  assert.equal(called, false);
  assert.equal(validateTicket(good).problems.length, 0);
});

test('no role and no PIM: the route and the page are open to any signed-in person', () => {
  assert.equal(roleForPath('/api/feedback/tickets'), null);
  assert.equal(VIEW_ROLES.feedback, undefined);
  const html = read('public/index.html');
  assert.match(html, /data-view="needs"[^\n]*\n\s*<a href="#feedback" data-view="feedback" class="nav-item"><span data-nav-icon="git-pull-request"><\/span>Feature requests<\/a>/);
  assert.equal(FEEDBACK_TITLE[0], 'Feature requests');
  assert.match(read('server/index.mjs'), /app\.post\('\/api\/feedback\/tickets'/);
});

// A tiny stand-in for the DOM: enough for the page shell (no DOM library in this repo).
function fakeDoc() {
  const node = tag => ({ tagName: tag, children: [], append(...k) { this.children.push(...k); }, replaceChildren(...k) { this.children = k; }, get textContent() { return this._t ?? this.children.map(c => typeof c === 'string' ? c : c.textContent).join(''); }, set textContent(v) { this._t = v; } });
  return { createElement: node, querySelectorAll: () => [] };
}
const find = (n, id) => n?.id === id ? n : (n?.children || []).map(c => find(c, id)).find(Boolean);

test('the form comes from r360 and is drawn into this page; r360 down or not set up shows a plain message instead', async () => {
  assert.equal(DRAFT_STORE, 'e360.feedback.draft');
  const run = async (status, importer) => { const root = { replaceChildren(...k) { this.children = k; }, children: [] }; const ui = createFeedbackUi({ root: () => root, api: async () => status, doc: fakeDoc(), storage: null, importer }); await ui.show(); return root.children[0]; };
  let mounted, asked;
  await run({ configured: true, r360Url: 'http://localhost:3660' }, async url => { asked = url; return { mountTicketForm: o => { mounted = o; } }; });
  assert.equal(asked, `http://localhost:3660${WIDGET_PATH}`);
  assert.equal(mounted.draftKey, DRAFT_STORE); assert.equal(mounted.appName, 'Entity 360'); assert.equal(mounted.root.id, 'feedback-slot');
  const down = await run({ configured: true, r360Url: 'http://localhost:3660' }, async () => { throw new TypeError('Failed to fetch dynamically imported module'); });
  assert.match(find(down, 'feedback-unavailable').textContent, /r360 can't be reached at http:\/\/localhost:3660.*kept in this browser/);
  const off = await run({ configured: false, r360Url: '' }, async () => { throw new Error('not called'); });
  assert.match(find(off, 'feedback-unavailable').textContent, /not set up.*Set-R360E360Tickets\.ps1 -Apply/);
  assert.equal(loadFailText({ configured: false }).tone, 'warn');
});

test('the page may load scripts from r360 only (CSP names the R360_URL origin)', () => {
  const src = read('server/index.mjs');
  assert.match(src, /const scriptSrc = \["'self'", feedbackConfig\(\)\.url\]/);
  assert.match(src, /script-src \$\{scriptSrc\}/);
  assert.match(src, /res\.json\(\{ configured: c\.configured, r360Url: c\.url/);
});
