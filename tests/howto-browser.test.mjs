import test from 'node:test';
import assert from 'node:assert/strict';
import { startHarness } from './e360-browser-harness.mjs';
import { openRail } from './open-rail.mjs';

// HOW-TO > Identity setup in a real browser: it opens from the rail with every section collapsed (the owner's rule), a
// section expands, and Copy buttons give the app-wide feedback ("Copied ✓"). Set HOWTO_SHOTS=<dir> to save screenshots.
test('Identity setup: sections start collapsed, expand, and Copy says Copied', async t => {
  const h = await startHarness(t); if (!h) return;
  t.after(() => h.close());
  const ctx = await h.browser.newContext({ viewport: { width: 1280, height: 800 }, permissions: ['clipboard-read', 'clipboard-write'] });
  await openRail(ctx);
  const page = await ctx.newPage(); const errors = []; page.on('pageerror', e => errors.push(e.message));
  await page.goto(`http://127.0.0.1:${h.port}/#howto-identity`);
  await page.waitForSelector('#howto-identity-panel .howto .panel h2');
  assert.equal(await page.textContent('#page-title'), 'Identity setup');
  const panels = page.locator('#howto-identity-panel .panel');
  const n = await panels.count();
  assert.ok(n >= 9, `panels (${n})`);
  assert.equal(await page.locator('#howto-identity-panel .panel.sec-folded').count(), n, 'every section starts collapsed');

  const matrix = panels.filter({ hasText: 'Which object do I need?' });
  await matrix.locator('.sec-fold').click();
  await page.waitForFunction(() => [...document.querySelectorAll('#howto-identity-panel .panel')].some(p => !p.classList.contains('sec-folded') && p.textContent.includes('Role-assignable security group')));

  const s1 = panels.filter({ hasText: 'Scenario 1' });
  await s1.locator('.sec-fold').first().click();
  // Each part of a scenario (portal, PowerShell, check, undo) is its own section and starts collapsed too.
  const parts = s1.locator('.howto-part');
  assert.equal(await parts.count(), 4);
  assert.equal(await s1.locator('.howto-part.sec-folded').count(), 4, 'every part starts collapsed');
  const ps = parts.filter({ hasText: 'The same in PowerShell' });
  await ps.locator('.sec-fold').click();
  const copy = ps.locator('button.howto-copy').first();
  await copy.click();
  await page.waitForFunction(el => /Copied/.test(el.textContent), await copy.elementHandle(), { timeout: 5000 });
  const clip = await page.evaluate(() => navigator.clipboard.readText());
  assert.match(clip, /New-MgGroup -DisplayName 'e360-howto-test-pim-ps'/);

  await page.waitForTimeout(2500);
  assert.equal(await page.locator('#howto-identity-panel button:has-text("Copied")').count(), 0, 'Copied ✓ goes away again');
  if (process.env.HOWTO_SHOTS) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: `${process.env.HOWTO_SHOTS}/howto-desktop.png`, fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: `${process.env.HOWTO_SHOTS}/howto-phone.png` });
  }
  assert.deepEqual(errors, []);
  await ctx.close();
});
