// Favorite pages and the Hide menu button (public/favorites.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFavorites, toggleFavorite, favoritesBarHtml, FAVORITES_STORE } from '../public/favorites.js';
import { startHarness } from './e360-browser-harness.mjs';

const store = value => ({ getItem: k => (k === FAVORITES_STORE ? value : null) });

test('readFavorites keeps unique page ids and survives junk', () => {
  assert.deepEqual(readFavorites(store('["devices","licenses","devices"]')), ['devices', 'licenses']);
  assert.deepEqual(readFavorites(store('["ok", 3, "<x>"]')), ['ok']);
  assert.deepEqual(readFavorites(store('{bad')), []);
  assert.deepEqual(readFavorites(store('{"a":1}')), []);
  assert.deepEqual(readFavorites(null), []);
  assert.deepEqual(readFavorites({ getItem() { throw new Error('blocked'); } }), []);
});

test('toggleFavorite adds at the end and removes again', () => {
  assert.deepEqual(toggleFavorite(['a'], 'b'), ['a', 'b']);
  assert.deepEqual(toggleFavorite(['a', 'b'], 'a'), ['b']);
});

test('favorites bar links each page, marks the current one, escapes names, and hints when empty', () => {
  const pages = new Map([['signins', { view: 'signins', name: 'Sign-ins', label: 'Sign-ins', section: 'Investigate', icon: '' }],
    ['my-summary', { view: 'my-summary', name: 'Summary', label: 'Summary (My account)', section: 'My account', icon: '' }],
    ['x', { view: 'x', name: '<b>', label: '<b>', section: '', icon: '' }]]);
  const out = favoritesBarHtml(['my-summary', 'signins', 'gone', 'x'], pages, 'signins');
  assert.match(out, /href="#my-summary"[^>]*><span>Summary \(My account\)<\/span>/);
  assert.match(out, /href="#signins" data-fav-view="signins" aria-current="page"/);
  assert.doesNotMatch(out, /gone/);
  assert.match(out, /&lt;b&gt;/);
  assert.match(out, /data-fav-remove="signins" data-busy="none"/);
  assert.match(favoritesBarHtml([], pages, null), /Select ☆ next to a page title/);
});

test('browser: star pages, use the bar with the menu hidden, and both settings survive a reload', async t => {
  const h = await startHarness(t, {}); if (!h) return;
  try {
    const { ctx, page, errors } = await h.open();
    await page.goto(`http://127.0.0.1:${h.port}/#licenses`);
    await page.waitForFunction(() => document.querySelector('#page-title').textContent === 'Licenses');
    assert.equal(await page.isHidden('#favorites-bar'), true, 'no favorites and the menu shown: no bar');
    assert.equal(await page.getAttribute('#favorite-toggle', 'aria-pressed'), 'false');
    await page.click('#favorite-toggle');
    assert.equal(await page.getAttribute('#favorite-toggle', 'aria-pressed'), 'true');
    assert.match(await page.textContent('#toast'), /Added Licenses to favorites/);
    await page.click('#navigation [data-view="events"]'); await page.click('#events-tabs .tab[data-tab="signins"]');
    await page.waitForFunction(() => document.querySelector('#page-title').textContent === 'Logs and events');
    assert.equal(await page.getAttribute('#favorite-toggle', 'aria-pressed'), 'false', 'star follows the page');
    await page.click('#favorite-toggle');
    assert.deepEqual(await page.$$eval('#favorites-bar [data-fav-view]', a => a.map(x => x.dataset.favView)), ['licenses', 'events']);

    // Hide the menu: the rail goes, the page takes the width, and favorites still navigate.
    await page.click('#rail-hide');
    assert.equal(await page.isHidden('#rail'), true);
    assert.equal(await page.$eval('.workspace', w => getComputedStyle(w).marginLeft), '0px');
    assert.equal(await page.textContent('#rail-hide'), 'Show menu');
    await page.click('#favorites-bar a[data-fav-view="licenses"]');
    await page.waitForFunction(() => document.querySelector('#page-title').textContent === 'Licenses');
    assert.equal(new URL(page.url()).hash, '#licenses');
    assert.equal(await page.getAttribute('#favorites-bar a[data-fav-view="licenses"]', 'aria-current'), 'page');

    // Reload: still hidden, favorites kept. Then remove one from the bar and show the menu again.
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#mode-badge')?.textContent.includes('LIVE'), null, { timeout: 15000 });
    assert.equal(await page.isHidden('#rail'), true);
    assert.equal(await page.$$eval('#favorites-bar [data-fav-view]', a => a.length), 2);
    await page.click('#favorites-bar [data-fav-remove="events"]');
    assert.deepEqual(await page.$$eval('#favorites-bar [data-fav-view]', a => a.map(x => x.dataset.favView)), ['licenses']);
    await page.click('#rail-hide');
    assert.equal(await page.isVisible('#rail'), true);
    assert.equal(await page.evaluate(() => localStorage.getItem('e360.rail.hidden')), '0');
    assert.deepEqual(errors, []);
    await ctx.close();
  } finally { await h.close(); }
});

test('browser: at phone width the Hide menu button is not shown and the favorites bar still is', async t => {
  const h = await startHarness(t, {}); if (!h) return;
  try {
    const { ctx, page } = await h.open({ before: p => p.addInitScript(() => { localStorage.setItem('e360.favorites', '["devices"]'); localStorage.setItem('e360.rail.hidden', '1'); }) });
    await page.setViewportSize({ width: 390, height: 800 });
    assert.equal(await page.isHidden('#rail-hide'), true);
    assert.equal(await page.isVisible('#favorites-bar a[data-fav-view="devices"]'), true);
    assert.equal(await page.isVisible('#nav-toggle'), true, 'the phone Menu button still opens the rail');
    await ctx.close();
  } finally { await h.close(); }
});
