// Elevation API (server/elevation.mjs) and the PowerShell for every elevation step (public/elevation-ps.js).
process.env.DEMO_MODE ??= 'true';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { freePort } from './free-port.mjs';

const TENANT = '11111111-1111-1111-1111-111111111111', ME = '33333333-3333-3333-3333-333333333333', OTHER = '44444444-4444-4444-4444-444444444444';
const RD = '62e90394-69f5-4237-9190-012177145e10', G = '22222222-2222-2222-2222-222222222222';
process.env.ENTRA_TENANT_ID = TENANT;
process.env.ENTRA_CLIENT_ID = '22222222-2222-2222-2222-222222222222';
process.env.ENTRA_CERT_THUMBPRINT = 'A'.repeat(40);
process.env.ENTRA_CERT_PRIVATE_KEY_PATH = 'C:\\outside\\entity360\\test-key.pem';
delete process.env.E360_ELEVATION_ORIGINS;
delete process.env.E360_ELEVATION_API;

const { elevationOrigins, elevationEnabled, isLoopback, resolveUser, eligible, active, approvals, elevateRequest, minutesLeft, activateUrl } = await import('../server/elevation.mjs');
const { psq, psRequest, psForRow, psSteps, psConnect, psDuration, psApprovals } = await import('../public/elevation-ps.js');
const { createApp } = await import('../server/index.mjs');
const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('only localhost origins are ever accepted as callers; default is ex360 on 8360', () => {
  assert.deepEqual(elevationOrigins({}), ['http://localhost:8360', 'http://127.0.0.1:8360']);
  assert.deepEqual(elevationOrigins({ E360_ELEVATION_ORIGINS: 'http://localhost:8360/, https://evil.example, http://localhost.evil.example:80, http://127.0.0.1:9000' }), ['http://localhost:8360', 'http://127.0.0.1:9000']);
  assert.deepEqual(elevationOrigins({ E360_ELEVATION_ORIGINS: '' }), []);
  assert.equal(elevationEnabled({ hosted: true }), false);
  assert.equal(elevationEnabled({ publicUrl: new URL('https://e360.example') }), false);
  assert.equal(elevationEnabled({ env: { E360_ELEVATION_API: 'false' } }), false);
  assert.equal(elevationEnabled({ env: {} }), true);
  assert.equal(isLoopback('127.0.0.1'), true); assert.equal(isLoopback('::ffff:127.0.0.1'), true); assert.equal(isLoopback('192.168.1.10'), false);
});

test('PowerShell: single quotes are escaped, ids are never pasted unchecked, durations are ISO', () => {
  assert.equal(psq("it's"), "'it''s'");
  assert.equal(psq('a\nb'), "'a b'");
  assert.equal(psDuration(90), 'PT1H30M'); assert.equal(psDuration(60), 'PT1H'); assert.equal(psDuration(1), 'PT5M');
  const bad = psRequest({ type: 'Group', name: 'x', target: { groupId: "'; Remove-Item C:\\ -Recurse; '", accessId: 'member' } }, { reason: "fix'it" });
  assert.ok(bad.includes("groupId          = '<group-id>'"));
  assert.ok(!bad.includes('Remove-Item'));
  assert.ok(bad.includes("justification    = 'fix''it'"));
});

test('PowerShell per row uses the Graph PIM cmdlets for groups and roles, and Az for Azure roles', () => {
  const g = psRequest({ type: 'Group', name: 'PIM-Exchange Data Recovery', target: { groupId: G, accessId: 'member' } }, { minutes: 120, reason: 'Recover mail' });
  assert.match(g, /New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest -BodyParameter \$params/);
  assert.match(g, /action\s+= 'selfActivate'/); assert.match(g, new RegExp(`groupId\\s+= '${G}'`)); assert.match(g, /duration = 'PT2H'/);
  const r = psRequest({ type: 'Entra role', name: 'Exchange Administrator', target: { roleDefinitionId: RD, directoryScopeId: '/' } }, { action: 'deactivate' });
  assert.match(r, /New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest/); assert.match(r, /'selfDeactivate'/); assert.doesNotMatch(r, /justification/);
  const az = psRequest({ type: 'Azure role', name: 'Reader', target: { scope: '/subscriptions/x', roleDefinitionId: '/providers/Microsoft.Authorization/roleDefinitions/y' } }, { reason: 'r' });
  assert.match(az, /New-AzRoleAssignmentScheduleRequest .* -RequestType SelfActivate .* -Justification 'r'/);
  const all = psForRow({ type: 'Group', name: 'g', target: { groupId: G, accessId: 'owner' } }, { tenantId: TENANT });
  assert.match(all, new RegExp(`Connect-MgGraph -TenantId '${TENANT}'`)); assert.match(all, /PrivilegedAssignmentSchedule\.ReadWrite\.AzureADGroup/); assert.match(all, /accessId\s+= 'owner'/);
  assert.match(psConnect({ types: ['Azure role'] }), /Connect-AzAccount/);
  assert.match(psApprovals(), /-On 'approver' -Filter "status eq 'PendingApproval'"/);
  assert.deepEqual(psSteps().map(s => s.step), [1, 2, 3, 4, 4, 5, 6]);
});

// Fake Graph for the unit tests: one eligible role, one active PIM group, one pending request, one approval.
function fakeApi() {
  const end = new Date(Date.now() + 90 * 60000).toISOString();
  return {
    calls: [],
    async pages(p) {
      this.calls.push(p);
      if (p.includes('roleEligibilityScheduleInstances')) return { rows: [{ id: 'e1', roleDefinitionId: RD, roleDefinition: { displayName: 'Exchange Administrator' }, directoryScopeId: '/', memberType: 'Direct', startDateTime: '2026-10-01T00:00:00Z', endDateTime: '2027-10-01T00:00:00Z' }] };
      if (p.includes('group/eligibilityScheduleInstances')) return { rows: [{ id: 'ge', groupId: G, accessId: 'member', memberType: 'Direct' }] };
      if (p.includes('group/assignmentScheduleInstances')) return { rows: [{ id: 'ga', groupId: G, accessId: 'member', assignmentType: 'activated', memberType: 'Direct', startDateTime: new Date().toISOString(), endDateTime: end }] };
      if (p.includes("roleAssignmentScheduleRequests/filterByCurrentUser(on='approver')")) return { rows: [{ id: 'ap1', approvalId: 'apv1', roleDefinitionId: RD, roleDefinition: { displayName: 'Exchange Administrator' }, directoryScopeId: '/', principalId: OTHER, principal: { userPrincipalName: 'lab.user1@contoso.com' }, justification: 'ticket 7', createdDateTime: '2026-12-02T10:00:00Z' }] };
      if (p.includes("roleAssignmentScheduleRequests/filterByCurrentUser(on='principal')")) return { rows: [{ id: 'pr1', roleDefinitionId: RD, roleDefinition: { displayName: 'Exchange Administrator' }, directoryScopeId: '/', justification: 'need it', approvalId: 'apv2', createdDateTime: '2026-12-02T10:00:00Z' }] };
      return { rows: [] };
    },
    async request(p) {
      this.calls.push(p);
      if (p.startsWith(`/v1.0/groups/${G}`)) return { displayName: 'PIM-Exchange Data Recovery' };
      if (p.startsWith('/v1.0/users/')) { const v = decodeURIComponent(p.split('/')[3].split('?')[0]); if (v === 'other@example.test' || v === OTHER) return { id: OTHER, userPrincipalName: 'other@example.test', displayName: 'Other' }; if (v === 'me@example.test') return { id: ME, userPrincipalName: 'me@example.test' }; }
      throw Object.assign(new Error('nf'), { status: 404 });
    },
  };
}
const viewer = { id: ME, upn: 'me@example.test', name: 'Me' };

test('resolveUser: me, own UPN and own id read as self; another UPN resolves; bad input is refused', async () => {
  const api = fakeApi();
  for (const v of [undefined, '', 'me', 'ME@example.test', ME]) assert.equal((await resolveUser(api, viewer, v)).self, true, String(v));
  assert.deepEqual(await resolveUser(api, viewer, 'other@example.test'), { id: OTHER, upn: 'other@example.test', name: 'Other', self: false });
  await assert.rejects(resolveUser(api, viewer, "x' or 1 eq 1"), /user must be/);
  await assert.rejects(resolveUser(api, viewer, 'nobody@example.test'), e => e.status === 404);
});

test('eligible: rows carry an activate link to /elevate and the PowerShell for that activation', async () => {
  const d = await eligible(fakeApi(), { ...viewer, self: true }, { base: 'http://localhost:3600', tenantId: TENANT });
  const role = d.rows.find(r => r.type === 'Entra role');
  assert.equal(role.canActivate, true);
  assert.match(role.activateUrl, /^http:\/\/localhost:3600\/elevate\?type=Entra\+role&name=Exchange\+Administrator&target=/);
  assert.match(role.powershell, /New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest/);
  const grp = d.rows.find(r => r.type === 'Group');
  assert.equal(grp.activeNow, true, 'an eligible group that is already active is listed, marked active');
  assert.match(d.powershell.list, /EligibilityScheduleInstanceByCurrentUser -On 'principal'/);
  const other = await eligible(fakeApi(), { id: OTHER, self: false }, { base: 'http://localhost:3600', tenantId: TENANT });
  assert.ok(other.rows.every(r => !r.canActivate && !r.activateUrl && !r.powershell), 'nobody activates for someone else');
});

test('active: minutes left, permanent flag, deactivate PowerShell and requests pending approval', async () => {
  const d = await active(fakeApi(), { ...viewer, self: true }, { tenantId: TENANT });
  const g = d.rows.find(r => r.type === 'Group');
  assert.equal(g.name, 'PIM-Exchange Data Recovery'); assert.ok(g.minutesLeft >= 88 && g.minutesLeft <= 90, String(g.minutesLeft));
  assert.equal(g.permanent, false); assert.equal(g.canDeactivate, true); assert.match(g.powershell, /selfDeactivate/);
  assert.deepEqual(d.pending.map(p => [p.type, p.name, p.state, p.reason]), [['Entra role', 'Exchange Administrator', 'Pending approval', 'need it']]);
  assert.equal(minutesLeft(null), null); assert.equal(minutesLeft('2000-01-01T00:00:00Z'), 0);
});

test('approvals: only what waits on the signed-in approver, with requester and reason', async () => {
  const api = fakeApi(), d = await approvals(api, { tenantId: TENANT });
  assert.deepEqual(d.rows.map(r => [r.type, r.name, r.requester, r.reason, r.approvalId]), [['Entra role', 'Exchange Administrator', 'lab.user1@contoso.com', 'ticket 7', 'apv1']]);
  assert.ok(api.calls.some(c => c.includes("filterByCurrentUser(on='approver')") && c.includes('PendingApproval')));
});

test('elevateRequest validates the row the same way My PIM does', () => {
  assert.deepEqual(elevateRequest({ type: 'Group', name: 'g', target: JSON.stringify({ groupId: G, accessId: 'member' }) }), { type: 'Group', name: 'g', target: { groupId: G, accessId: 'member' } });
  assert.throws(() => elevateRequest({ type: 'Group', target: '{"groupId":"x","accessId":"member"}' }), /Invalid group/);
  assert.throws(() => elevateRequest({ type: 'Nope', target: '{}' }), /Invalid type/);
  assert.throws(() => elevateRequest({ type: 'Group', target: '{bad' }), /Invalid target/);
  const u = new URL(activateUrl('http://localhost:3600', { type: 'Group', name: 'g', target: { groupId: G, accessId: 'member' } }));
  assert.deepEqual(JSON.parse(u.searchParams.get('target')), { groupId: G, accessId: 'member' });
});

// ---- The real app: signed in through the real callback with mocked MSAL and a mocked Graph ----
const graph = async url => {
  const u = new URL(url), p = decodeURIComponent(u.pathname + u.search);
  let body = { value: [] };
  if (p.startsWith('/v1.0/users/other@example.test')) body = { id: OTHER, userPrincipalName: 'other@example.test', displayName: 'Other' };
  else if (p.includes('roleEligibilityScheduleInstances')) body = { value: [{ id: 'e1', roleDefinitionId: RD, roleDefinition: { displayName: 'Exchange Administrator' }, directoryScopeId: '/' }] };
  return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
};
async function signedIn(t, roles, options = {}) {
  const port = await freePort();
  let authRequest;
  const account = { homeAccountId: `u.${TENANT}`, localAccountId: ME, tenantId: TENANT, username: 'me@example.test', name: 'Me' };
  const mock = {
    getAuthCodeUrl: async o => { authRequest = o; return `https://login.example.test/authorize?state=${o.state}`; },
    acquireTokenByCode: async () => ({ account, idTokenClaims: { nonce: authRequest.nonce, roles, oid: ME }, accessToken: 'x' }),
    acquireTokenSilent: async () => ({ accessToken: 'x' }),
    getTokenCache: () => ({ serialize: () => '{}', deserialize() {} }),
  };
  const server = createApp({ port, confidential: true, enforceRoles: true, demoMode: false, createConfidential: () => mock, certificate: () => ({ thumbprint: 'A'.repeat(40), privateKey: 'test' }), apiFetcher: graph, ...options }).listen(port, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  t.after(() => new Promise(r => server.close(r)));
  const base = `http://127.0.0.1:${port}`, host = `localhost:${port}`;
  const cookie = (await fetch(base + '/api/session', { headers: { Host: host } })).headers.get('set-cookie').split(';')[0];
  const get = (p, headers = {}, init = {}) => fetch(base + p, { redirect: 'manual', ...init, headers: { Host: host, Cookie: cookie, ...headers } });
  const login = await get(`/auth/login${options.returnTo ? `?return=${encodeURIComponent(options.returnTo)}` : ''}`);
  assert.equal(login.status, 302);
  const back = await get(`/auth/callback?code=${'c'.repeat(20)}&state=${authRequest.state}`);
  return { get, back, port };
}

test('API: ex360 on localhost:8360 can read with credentials; other origins are refused', async t => {
  const { get } = await signedIn(t, ['E360.Reader']);
  const ok = await get('/api/elevation/eligible?user=me', { Origin: 'http://localhost:8360', 'Sec-Fetch-Site': 'same-site' });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('access-control-allow-origin'), 'http://localhost:8360');
  assert.equal(ok.headers.get('access-control-allow-credentials'), 'true');
  const body = await ok.json();
  assert.equal(body.rows[0].name, 'Exchange Administrator'); assert.match(body.rows[0].activateUrl, /\/elevate\?/);
  for (const origin of ['https://evil.example', 'http://localhost:9999']) assert.equal((await get('/api/elevation/eligible', { Origin: origin })).status, 403, origin);
  assert.equal((await get('/api/elevation/eligible', { Origin: 'http://localhost:8360', 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  // Only reads are open to the other app: no CORS for any other route, and no activation from it.
  const other = await get('/api/me/pim', { Origin: 'http://localhost:8360' });
  assert.equal(other.status, 403);
  const post = await get('/api/elevation/activate', { Origin: 'http://localhost:8360', 'Content-Type': 'application/json' }, { method: 'POST', body: '{}' });
  assert.equal(post.status, 403);
  const ps = await (await get('/api/elevation/powershell')).json();
  assert.match(ps.steps[0].script, new RegExp(`Connect-MgGraph -TenantId '${TENANT}'`));
});

test('API: another user needs E360.Reader; yourself needs only a sign-in', async t => {
  const none = await signedIn(t, []);
  assert.equal((await none.get('/api/elevation/active?user=me')).status, 200);
  const r = await none.get('/api/elevation/eligible?user=other@example.test');
  assert.equal(r.status, 403); assert.match((await r.json()).error, /E360\.Reader/);
  const reader = await signedIn(t, ['E360.Reader']);
  const ok = await reader.get('/api/elevation/eligible?user=other@example.test');
  assert.equal(ok.status, 200); assert.equal((await ok.json()).user.self, false);
});

test('sign-in returns to /elevate only, never to another site', async t => {
  const a = await signedIn(t, [], { returnTo: '/elevate?type=Group&name=g' });
  assert.equal(a.back.headers.get('location'), '/elevate?type=Group&name=g');
  const b = await signedIn(t, [], { returnTo: 'https://evil.example/elevate' });
  assert.equal(b.back.headers.get('location'), '/');
  const c = await signedIn(t, [], { returnTo: '//evil.example/elevate' });
  assert.equal(c.back.headers.get('location'), '/');
  const page = await a.get('/elevate?type=Group');
  assert.equal(page.status, 200); assert.match(await page.text(), /src="\/elevate\.js"/);
});

test('pages: My PIM shows the PowerShell under Activate; the reference page lists every step; nothing inline', () => {
  const pim = read('public/pim.js');
  assert.match(pim, /psBlockHtml\(row, \{ esc, tenantId, minutes: def \}\)/);
  assert.match(pim, /data-ps-block hidden/, 'hidden until asked, so the form keeps its size');
  assert.match(pim, /PowerShell and API/);
  for (const f of ['public/elevate.html', 'public/elevation-api.html']) {
    const html = read(f);
    assert.doesNotMatch(html, /<script(?![^>]*src=)/, `${f} has no inline script (CSP)`);
    assert.doesNotMatch(html, /\son[a-z]+=/i, `${f} has no inline handlers`);
  }
  const api = read('public/elevation-api.html');
  for (const id of ['rules', 'api', 'elevate', 'powershell', 'portal']) assert.match(api, new RegExp(`<section id="${id}">`));
  assert.match(api, /guide-page\.js/, 'sections fold and start collapsed');
});
