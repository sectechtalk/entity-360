// INVESTIGATE > Access > Exchange & Purview: live PowerShell read with the viewer's own tokens.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { exchangeAccess, parseExoResult, exoConfig, ps51Env } from '../server/exchange-access.mjs';
import { exoPanel, exoUrl } from '../public/exo-access.js';
import { B3_TABS, b3Url, b3Panel } from '../public/tab-tables.js';
const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

const U = '11111111-1111-1111-1111-111111111111', G = '22222222-2222-2222-2222-222222222222';
const graph = () => ({
  async request(p) { if (p.startsWith(`/v1.0/users/${U}`)) return { id: U, userPrincipalName: 'alex@contoso.test', displayName: 'Alex', mail: 'alex@contoso.test' }; throw Object.assign(new Error('x'), { status: 404 }); },
  async pages(p) { if (p.includes('transitiveMemberOf')) return { rows: [{ id: G, displayName: 'mesg-helpdesk', mail: 'helpdesk@contoso.test' }] }; return { rows: [] }; },
});
const on = { enabled: true, cloud: false, platform: 'win32' };
const live = {
  status: 'live',
  exchange: { status: 'live', roleGroups: [{ name: 'Recipient Management', via: 'Through mesg-helpdesk', roles: ['Mail Recipients', 'Distribution Groups'] }], directAssignments: [{ role: 'View-Only Configuration', scope: '', name: 'View-Only Configuration-alex' }], ownMailbox: [{ right: 'Full Access', holder: 'boss@contoso.test', inherited: false }], canAccess: [{ mailbox: 'Shared Finance', address: 'finance@contoso.test', kind: 'SharedMailbox', right: 'Full Access', via: 'Through mesg-helpdesk' }], mailboxesChecked: 12, notes: [] },
  purview: { status: 'live', roleGroups: [{ name: 'eDiscovery Manager', via: 'Direct', roles: ['Case Management', 'Search'] }] },
};

test('runs the script with the tokens and every group the user is in, and returns both planes', async () => {
  let seen;
  const tokens = { exchange: 'EXO-TOKEN', compliance: 'SCC-TOKEN' };
  const r = await exchangeAccess(graph(), U, { viewerUpn: 'viewer@contoso.test', getToken: async k => tokens[k], config: on, run: async input => { seen = input; return JSON.stringify(live); } });
  assert.equal(seen.exchangeToken, 'EXO-TOKEN'); assert.equal(seen.complianceToken, 'SCC-TOKEN'); assert.equal(seen.viewerUpn, 'viewer@contoso.test');
  assert.deepEqual(seen.target, { id: U, upn: 'alex@contoso.test', name: 'Alex' });
  assert.deepEqual(seen.groups, [{ id: G, name: 'mesg-helpdesk', mail: 'helpdesk@contoso.test' }]);
  assert.equal(r.status, 'live'); assert.equal(r.groupsChecked, 1);
  assert.equal(r.exchange.roleGroups[0].via, 'Through mesg-helpdesk');
  assert.equal(r.exchange.directAssignments[0].scope, 'Organization');
  assert.equal(r.purview.roleGroups[0].name, 'eDiscovery Manager');
  assert.equal(JSON.stringify(r).includes('TOKEN'), false, 'tokens never come back to the browser');
});

test('no Exchange token: says what to run, never starts PowerShell', async () => {
  let ran = false;
  const r = await exchangeAccess(graph(), U, { getToken: async () => { throw Object.assign(new Error('no'), { status: 403 }); }, config: on, run: async () => { ran = true; return '{}'; } });
  assert.equal(ran, false); assert.equal(r.status, 'notConnected'); assert.match(r.message, /Grant-E360ExchangeScopes\.ps1/);
});

test('Purview token missing still reads Exchange; the script reports Purview as not connected', async () => {
  let seen;
  await exchangeAccess(graph(), U, { getToken: async k => { if (k === 'compliance') throw new Error('no'); return 'T'; }, config: on, run: async i => { seen = i; return JSON.stringify(live); } });
  assert.equal(seen.complianceToken, null);
  assert.match(read('server/exo/Get-E360ExchangeAccess.ps1'), /notConnected/);
});

test('cloud-hosted and non-Windows copies skip the read with a reason', async () => {
  const cloud = await exchangeAccess(graph(), U, { config: { enabled: false, cloud: true, platform: 'linux' } });
  assert.equal(cloud.status, 'cloud');
  const off = await exchangeAccess(graph(), U, { config: { enabled: false, cloud: false, platform: 'linux' } });
  assert.equal(off.status, 'off'); assert.match(off.message, /Windows/);
  assert.equal(exoConfig({ CONTAINER_APP_NAME: 'x' }, 'win32').enabled, false);
  assert.equal(exoConfig({ E360_EXO_ENABLED: 'false' }, 'win32').enabled, false);
  assert.equal(exoConfig({}, 'win32').enabled, true);
});

test('timeouts and unreadable output become error results', async () => {
  const t = await exchangeAccess(graph(), U, { getToken: async () => 'T', config: on, run: async () => { throw Object.assign(new Error('t'), { killed: true }); } });
  assert.equal(t.status, 'error'); assert.match(t.message, /timed out/);
  assert.equal(parseExoResult('not json').status, 'error');
  assert.equal(parseExoResult('{"status":"noModule","message":"ExchangeOnlineManagement 3.4.0 is installed"}').status, 'noModule');
  assert.equal(parseExoResult('{"status":"live","exchange":{"status":"weird"}}').exchange.status, 'error');
});

test('panel renders each section, and unread planes say why', () => {
  const h = { esc: s => String(s ?? ''), emptyBox: s => `<div class="empty">${s}</div>`, linkBtn: (u, l) => `<a href="${u}">${l}</a>`, fmtTime: x => x, resultBadge: x => x };
  const html = exoPanel({ data: { ...parseExoResult(JSON.stringify(live)), target: { upn: 'alex@contoso.test' }, groupsChecked: 1, links: {} } }, h);
  for (const s of ['Recipient Management', 'View-Only Configuration', 'Shared Finance', 'boss@contoso.test', 'eDiscovery Manager', 'Through mesg-helpdesk']) assert.ok(html.includes(s), s);
  const denied = exoPanel({ data: { status: 'live', exchange: { status: 'denied', message: 'Could not connect to Exchange Online: 401' }, purview: { status: 'notConnected', message: 'No Purview token' }, links: {} } }, h);
  assert.match(denied, /Not readable with your sign-in/); assert.match(denied, /Not connected/);
  assert.match(exoPanel({ data: { status: 'usersOnly', message: 'apply to users only' } }, h), /users only/);
  assert.equal(b3Panel('exo', { loading: true }, h).includes('10 to 40 seconds'), true);
});

test('tab, URL and route: on demand under /api/investigate (E360.Reader), users only', () => {
  assert.ok(B3_TABS.exo);
  assert.equal(b3Url('exo', { id: U, type: 'user' }), exoUrl({ id: U, type: 'user' }));
  assert.match(exoUrl({ id: U }), /^\/api\/investigate\/exchange\?id=/);
  assert.match(read('public/index.html'), /data-tab="exo"[^>]*>Exchange &amp; Purview<\/button><button class="tab" role="tab" data-tab="groups"/);
  const idx = read('server/index.mjs');
  assert.match(idx, /app\.get\('\/api\/investigate\/exchange'/);
  assert.match(idx, /status: 'usersOnly'/);
});

test('the PowerShell script only reads, takes input on stdin, and the grant script adds only Exchange.Manage', () => {
  const ps = read('server/exo/Get-E360ExchangeAccess.ps1');
  assert.match(ps, /\[Console\]::In\.ReadToEnd\(\)/);
  assert.doesNotMatch(ps, /\b(Set|New|Remove|Add|Enable|Disable|Update)-(Mailbox|RoleGroup|Management|EXO|Recipient)/);
  assert.match(ps, /Connect-ExchangeOnline -AccessToken/); assert.match(ps, /Connect-IPPSSession -AccessToken/);
  const src = read('server/exchange-access.mjs');
  assert.match(src, /child\.stdin\.end\(JSON\.stringify\(input\)\)/);
  assert.doesNotMatch(src, /'-File', script, \.\.\./, 'no input on the command line');
  const grant = read('Grant-E360ExchangeScopes.ps1');
  assert.match(grant, /\$ScopeName = 'Exchange\.Manage'/);
  assert.match(grant, /00000002-0000-0ff1-ce00-000000000000/); assert.match(grant, /00000007-0000-0ff1-ce00-000000000000/);
  assert.doesNotMatch(grant, /admin-consent --id|ManageAsApp/);
});

test('a script that fails says why on the tab, with tokens scrubbed', async () => {
  const fail = Object.assign(new Error('no output'), { stderr: 'Import-Module : Could not load file or assembly Microsoft.Identity.Client token eyJabc.def.ghi' });
  const r = await exchangeAccess(graph(), U, { getToken: async () => 'T', config: on, run: async () => { throw fail; } });
  assert.match(r.message, /did not complete on this host: Import-Module : Could not load file or assembly/);
  assert.doesNotMatch(r.message, /eyJ/);
  assert.match(read('server/exo/Get-E360ExchangeAccess.ps1'), /trap \{ Out-Result @\{ status = 'error'; message = "The Exchange script stopped at step/);
});

test('Windows PowerShell 5.1 is started without PowerShell 7 module folders on its path', () => {
  const env = ps51Env({ Path: 'C:\\Windows', PSModulePath: 'C:\\Program Files\\PowerShell\\7\\Modules;C:\\Users\\a\\Documents\\PowerShell\\Modules', USERPROFILE: 'C:\\Users\\a' });
  assert.deepEqual(env, { Path: 'C:\\Windows', USERPROFILE: 'C:\\Users\\a' });
  assert.equal('psmodulepath' in ps51Env({ psmodulepath: 'x' }), false);
  assert.match(read('server/exchange-access.mjs'), /windowsHide: true, env: ps51Env\(\) \}/);
});

test('the five parts are separate collapsible cards, and long descriptions wrap in their own cell', () => {
  const h = { esc: s => String(s ?? ''), emptyBox: s => `<div class="empty">${s}</div>`, linkBtn: (u, l) => `<a href="${u}">${l}</a>`, fmtTime: x => x, resultBadge: x => x };
  const html = exoPanel({ data: { ...parseExoResult(JSON.stringify(live)), target: { upn: 'alex@contoso.test' }, groupsChecked: 1, links: {} } }, h);
  const titles = [...html.matchAll(/<div class="e360-section exo-part"><h3>([^<]+)/g)].map(m => m[1].trim());
  assert.deepEqual(titles, ['Exchange role groups', 'Direct Exchange role assignments', 'Mailboxes this user can use', "Who can use this user's mailbox", 'Purview role groups']);
  assert.doesNotMatch(html, /<details[^>]* open/);
  const css = read('public/styles.css');
  assert.match(css, /\.table-wrap td>small\.exo-desc\{display:block;white-space:normal/);
  assert.match(css, /\.exo-part\{border:1px solid var\(--border\)/);
  assert.match(read('public/sections.js'), /\.e360-section/);
});
