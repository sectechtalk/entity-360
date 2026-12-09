// Devices (INVESTIGATE) and My device (MY ACCOUNT) render the same card fields from the same function.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { accountDeviceCards, deviceFacts } from '../public/device-cards.js';

const esc = s => String(s), fmtTime = t => `T(${t})`, badge = s => `[${s}]`;
const LABELS = ['Compliance', 'Linked as', 'Operating system', 'Model', 'Serial number', 'Ownership', 'Encrypted', 'Enrolled', 'Last sync', 'Management agent', 'Last sign-in', 'Join type', 'Entra device ID', 'Entra managed', 'Entra compliant'];
const D1 = '11111111-1111-1111-1111-111111111111', E1 = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', E2 = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', I1 = 'cccccccc-cccc-cccc-cccc-cccccccccccc';

test('My device merges Intune and Entra on device ID and keeps every field either list returned', () => {
  const sections = {
    intune: [{ id: I1, deviceId: D1, name: 'LAPTOP', os: 'Windows', version: '10.0.26100', compliance: 'compliant', agent: 'mdm', lastSync: '2026-12-01T00:00:00Z', ownership: 'company', manufacturer: 'HP', model: 'EliteBook', serial: 'SN1', encrypted: true, enrolled: '2026-01-01T00:00:00Z' }],
    devices: [
      { id: E1, deviceId: D1, name: 'LAPTOP', os: 'Windows', version: '10.0.26100', trust: 'AzureAd', managed: true, compliant: true, lastSignIn: '2026-12-02T00:00:00Z' },
      { id: E2, deviceId: '22222222-2222-2222-2222-222222222222', name: 'PHONE', os: 'iOS', version: '18.1', trust: 'Workplace', managed: false, compliant: false, lastSignIn: null },
    ],
  };
  const cards = accountDeviceCards(sections);
  assert.deepEqual(cards.map(c => [c.name, c.source, c.intuneId, c.entraId]), [['LAPTOP', 'intune', I1, E1], ['PHONE', 'directory', null, E2]]);
  const f = Object.fromEntries(deviceFacts(cards[0], { esc, fmtTime, badge }));
  assert.deepEqual(Object.keys(f), LABELS);
  assert.equal(f.Compliance, '[compliant]'); assert.equal(f.Model, 'HP EliteBook'); assert.equal(f['Serial number'], 'SN1'); assert.equal(f.Encrypted, 'Yes');
  assert.equal(f.Ownership, 'Corporate'); assert.equal(f['Management agent'], 'mdm'); assert.equal(f['Last sync'], 'T(2026-12-01T00:00:00Z)');
  assert.equal(f['Last sign-in'], 'T(2026-12-02T00:00:00Z)'); assert.equal(f['Join type'], 'Entra joined (AzureAd)'); assert.equal(f['Entra device ID'], D1);
  assert.equal(f['Entra managed'], 'Yes'); assert.equal(f['Entra compliant'], 'Yes');
  const g = Object.fromEntries(deviceFacts(cards[1], { esc, fmtTime, badge }));
  assert.deepEqual(Object.keys(g), LABELS);
  assert.equal(g.Compliance, '[Not in Intune]'); assert.equal(g['Serial number'], 'Needs an Intune record'); assert.equal(g['Join type'], 'Registered (Workplace)'); assert.equal(g['Entra managed'], 'No');
});

test('Investigate device records produce the same field list', () => {
  const intune = { name: 'LAPTOP', status: 'noncompliant', source: 'intune', relation: 'Intune primary user', trustType: null, evidence: { operatingSystem: 'Windows', managementAgent: 'mdm', azureADDeviceId: D1 }, entra: null };
  const entra = { name: 'PHONE', status: 'Not in Intune', source: 'directory', relation: 'Entra registered or owned', trustType: 'Workplace', evidence: { deviceId: D1, isManaged: false, approximateLastSignInDateTime: '2026-12-02T00:00:00Z' } };
  for (const p of [intune, entra]) assert.deepEqual(deviceFacts(p, { esc, fmtTime, badge }).map(([k]) => k), LABELS);
  assert.equal(Object.fromEntries(deviceFacts(intune, { esc, fmtTime, badge }))['Entra device ID'], D1);
  assert.equal(Object.fromEntries(deviceFacts(entra, { esc, fmtTime, badge }))['Last sign-in'], 'T(2026-12-02T00:00:00Z)');
});

test('both pages call the one shared card renderer, and the nav order and label match the request', async () => {
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8'), acct = await readFile(new URL('../public/account.js', import.meta.url), 'utf8');
  assert.match(app, /renderDeviceCards\(\$\('#device-cards'\)/); assert.match(app, /renderDeviceCards: \(root, dev, states, rerender\) => renderDeviceCards\(root, dev, states, 'mydev', rerender\)/);
  assert.match(acct, /renderDeviceCards\(grid, cards, myDeviceStates, draw\)/);
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');
  const views = [...html.matchAll(/data-view="([^"]+)"/g)].map(m => m[1]);
  assert.equal(views[views.indexOf('health') - 1], 'incidents');
  assert.match(html, /data-view="my-summary"[^>]*><span data-nav-icon="circle-user"><\/span>My summary<\/a>/);
});
