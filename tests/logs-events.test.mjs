// INVESTIGATE > Logs and Events (public/logs-events.js): Authorization log, Entra audit, PIM requests and Provisioning
// as tabs of one page, and the old addresses (#authz, #access/audit, #access/pimreq, #access/prov) still opening them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { legacyEventsHash, pickEventsTab, eventsTabs, RENAMED_VIEWS, tabView, railView } from '../public/logs-events.js';
import { readFavorites, FAVORITES_STORE } from '../public/favorites.js';
import { startHarness } from './e360-browser-harness.mjs';
const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

test('old addresses map to their Logs and Events tab; others are left alone', () => {
  assert.equal(legacyEventsHash('#authz'), '#events/authz');
  assert.equal(legacyEventsHash('#access/audit'), '#events/audit');
  assert.equal(legacyEventsHash('#access/pimreq'), '#events/pimreq');
  assert.equal(legacyEventsHash('#/access/prov?x=1'), '#events/prov');
  assert.equal(legacyEventsHash('#events/signins'), '#signins');
  assert.equal(legacyEventsHash('#events/activity'), '#activity');
  for (const h of ['#access', '#access/ca', '#access/roles', '#events/audit', '#signins', '#activity', '#summary', '', null]) assert.equal(legacyEventsHash(h), null, String(h));
  assert.equal(RENAMED_VIEWS.authz, 'events');
});

test('Sign-ins and Azure activity are tabs that open their own page; the rail shows Logs and Events for them', () => {
  assert.equal(tabView('signins'), 'signins');
  assert.equal(tabView('activity'), 'activity');
  for (const t of ['authz', 'audit', 'pimreq', 'prov']) assert.equal(tabView(t), 'events');
  for (const v of ['events', 'signins', 'activity']) assert.equal(railView(v), 'events');
  assert.equal(railView('access'), 'access');
  const html = read('public/index.html');
  const nav = html.slice(html.indexOf('>INVESTIGATE<'), html.indexOf('>MY ACCOUNT<'));
  for (const v of ['signins', 'activity', 'authz']) assert.doesNotMatch(nav, new RegExp(`data-view="${v}"`));
});

test('the Authorization log tab is for admins only; others land on Entra audit', () => {
  assert.deepEqual(eventsTabs({ admin: true }), ['authz', 'audit', 'pimreq', 'prov']);
  assert.deepEqual(eventsTabs({ admin: false }), ['audit', 'pimreq', 'prov']);
  assert.equal(pickEventsTab(null, { admin: true }), 'authz');
  assert.equal(pickEventsTab('authz', { admin: false }), 'audit');
  assert.equal(pickEventsTab('prov', { admin: false }), 'prov');
  assert.equal(pickEventsTab('nonsense', { admin: false }), 'audit');
});

test('a saved Authorization log favorite becomes Logs and Events', () => {
  const store = { getItem: k => k === FAVORITES_STORE ? JSON.stringify(['authz', 'summary', 'signins', 'activity', 'events']) : null };
  assert.deepEqual(readFavorites(store), ['events', 'summary']);
});

test('Access keeps only current access; the event logs live on Logs and Events', () => {
  const html = read('public/index.html');
  const access = html.match(/aria-label="Access">(.*?)<\/div>/)[1];
  for (const tab of ['audit', 'pimreq', 'prov']) assert.doesNotMatch(access, new RegExp(`data-tab="${tab}"`));
  const bar = html.slice(html.indexOf('id="events-tabs"'), html.indexOf('id="loading"'));
  for (const tab of ['authz', 'activity', 'audit', 'pimreq', 'prov', 'signins']) assert.match(bar, new RegExp(`data-tab="${tab}"`));
  assert.match(html.slice(html.indexOf('id="events-page"'), html.indexOf('id="pim-page"')), /id="authz-panel"/);
});

const TABLE = {
  entraAudit: { rows: [{ time: '2026-12-01T10:00:00Z', activity: 'Add member to role', category: 'RoleManagement', initiator: 'admin@example.test', target: 'megan@example.test', result: 'success', role: 'Global Reader', pim: true }] },
  pimRequests: { rows: [{ role: 'Global Reader', scope: '/', action: 'selfActivate', status: 'Provisioned', justification: 'ticket 7', created: '2026-12-01T09:00:00Z' }] },
  provisioning: { rows: [{ time: '2026-12-01T08:00:00Z', app: 'ServiceNow', action: 'update', status: 'failure', error: 'Attribute mismatch', target: 'megan' }] },
};

test('browser: tabs load for the selected user, and old links open the matching tab', async t => {
  const h = await startHarness(t, { roles: ['E360.Reader', 'E360.Admin', 'E360.SignIns'] }); if (!h) return;
  try {
    const route = async page => {
      await page.route('**/api/tab-table**', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(TABLE[new URL(r.request().url()).searchParams.get('table')] || { rows: [] }) }));
      await page.route('**/api/authz/log', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ enforced: true, rows: [{ time: '2026-12-01T07:00:00Z', user: 'megan@example.test', path: '/api/billing', role: 'E360.Billing', outcome: 'denied' }] }) }));
    };
    const { ctx, page, errors } = await h.open({ before: route });
    const base = `http://127.0.0.1:${h.port}/`;
    // The nav item sits under INVESTIGATE; Authorization log is no longer its own item.
    assert.equal(await page.$('#navigation [data-view="authz"]'), null);
    await page.click('#navigation [data-view="events"]');
    assert.equal(await page.textContent('#page-title'), 'Logs and events');
    await page.waitForSelector('#authz-panel:not([hidden]) td.authz-time');
    assert.match(page.url(), /#events\/authz$/);
    // Wait for the signed-in user to load, then each Entra tab shows that user's rows.
    await page.waitForFunction(() => document.querySelector('#current-name')?.textContent === 'Megan', null, { timeout: 15000 });
    for (const [tab, text] of [['audit', 'Add member to role'], ['pimreq', 'ticket 7'], ['prov', 'Attribute mismatch']]) {
      await page.click(`#events-tabs .tab[data-tab="${tab}"]`);
      await page.waitForFunction(x => document.querySelector('#events-tab-body')?.textContent.includes(x), text, { timeout: 10000 });
      assert.equal(await page.isHidden('#authz-panel'), true);
      assert.match(page.url(), new RegExp(`#events/${tab}$`));
      assert.match(await page.textContent('#events-portal-links'), /Open in the portal/);
    }
    // Old bookmarks: a fresh load and an address typed while the app is open.
    for (const [old, tab] of [['access/audit', 'audit'], ['access/pimreq', 'pimreq'], ['access/prov', 'prov'], ['authz', 'authz']]) {
      await page.goto(`${base}#${old}`);
      await page.waitForFunction(x => document.querySelector('#events-tabs .tab[aria-selected="true"]')?.dataset.tab === x && !document.querySelector('#events-page').hidden, tab, { timeout: 15000 });
      assert.match(page.url(), new RegExp(`#events/${tab}$`));
    }
    await page.click('#navigation [data-view="summary"]');
    await page.evaluate(() => { location.hash = '#access/pimreq'; });
    await page.waitForFunction(() => document.querySelector('#events-tabs .tab[aria-selected="true"]')?.dataset.tab === 'pimreq' && !document.querySelector('#events-page').hidden, null, { timeout: 10000 });
    assert.equal(await page.textContent('#page-title'), 'Logs and events');
    await page.waitForFunction(() => document.querySelector('#current-name')?.textContent === 'Megan' && document.querySelector('#loading').hidden, null, { timeout: 15000 });
    // Sign-ins and Azure activity: tabs on the same strip, each opening its own page; the rail keeps Logs and Events lit.
    for (const [tab, panel] of [['signins', '#signins-page'], ['activity', '#activity-page']]) {
      await page.click(`#events-tabs .tab[data-tab="${tab}"]`);
      await page.waitForFunction(p => !document.querySelector(p).hidden, panel, { timeout: 10000 });
      assert.equal(new URL(page.url()).hash, `#${tab}`);
      assert.equal(await page.textContent('#page-title'), 'Logs and events');
      assert.equal(await page.getAttribute('#navigation .active', 'data-view'), 'events');
      assert.equal(await page.getAttribute('#events-tabs .tab[aria-selected="true"]', 'data-tab'), tab);
      assert.equal(await page.isHidden('#events-page'), true);
    }
    await page.click('#events-tabs .tab[data-tab="prov"]');
    await page.waitForFunction(() => !document.querySelector('#events-page').hidden && document.querySelector('#signins-page').hidden);
    await page.goto(`${base}#signins`);
    await page.waitForFunction(() => !document.querySelector('#signins-page').hidden && !document.querySelector('#events-tabs').hidden, null, { timeout: 15000 });
    // Access no longer offers the moved tabs.
    await page.click('#navigation [data-view="access"]');
    assert.equal(await page.$$eval('#access-page .tab', ts => ts.filter(x => ['audit', 'pimreq', 'prov'].includes(x.dataset.tab)).length), 0);
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await h.close(); }
});
