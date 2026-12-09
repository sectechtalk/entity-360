// Intune and Defender XDR roles, read live through Graph on Access > Admin roles, My access and the PDF report.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { intuneRoles, defenderRoles, principalMap, intunePermissions } from '../server/rbac-planes.mjs';
import { liveReport } from '../server/live.mjs';
import { myRoles } from '../server/my-roles.mjs';
import { ROLE_KINDS } from '../public/group-types.js';
const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

const U = '11111111-1111-1111-1111-111111111111', G1 = '22222222-2222-2222-2222-222222222222', G2 = '33333333-3333-3333-3333-333333333333', OTHER = '44444444-4444-4444-4444-444444444444', SCOPEG = '55555555-5555-5555-5555-555555555555';
const intuneAssignments = [
  { id: 'ia1', displayName: 'Helpdesk east', members: [G1], scopeType: 'resourceScope', resourceScopes: [SCOPEG] },
  { id: 'ia2', displayName: 'Not ours', members: [OTHER], scopeType: 'allDevices' },
  { id: 'ia3', displayName: 'Nested admins', members: [G2], scopeType: 'allDevicesAndLicensedUsers' },
];
const defenderAssignments = [
  { id: 'da1', displayName: 'SOC analysts', principalIds: [U], appScopeIds: ['/'], roleDefinition: { displayName: 'Security Operator', isBuiltIn: false, rolePermissions: [{ allowedResourceActions: ['microsoft.xdr/secops/securitydata/read'] }] } },
  { id: 'da2', displayName: 'Others', principalIds: [OTHER], roleDefinition: { displayName: 'Nope' } },
];
const def = { displayName: 'Help Desk Operator', isBuiltIn: true, rolePermissions: [{ resourceActions: [{ allowedResourceActions: ['Microsoft.Intune_ManagedDevices_Read', 'Microsoft.Intune_RemoteTasks_Reboot'] }] }] };

const graph = (fail = {}) => ({
  calls: [],
  async pages(p) {
    this.calls.push(p);
    for (const [k, st] of Object.entries(fail)) if (p.includes(k)) throw Object.assign(new Error('denied'), { status: st });
    if (p === '/v1.0/deviceManagement/roleAssignments') return { rows: intuneAssignments };
    if (p.startsWith('/beta/roleManagement/defender/roleAssignments')) return { rows: defenderAssignments };
    if (p.includes('/transitiveMemberOf/')) return { rows: [{ id: G1, displayName: 'sg-intune-helpdesk' }, { id: G2, displayName: 'sg-nested' }] };
    if (p.includes('/memberOf/')) return { rows: [{ id: G1, displayName: 'sg-intune-helpdesk' }] };
    return { rows: [] };
  },
  async request(p) {
    this.calls.push(p);
    for (const [k, st] of Object.entries(fail)) if (p.includes(k)) throw Object.assign(new Error('denied'), { status: st });
    if (p === `/v1.0/users/${U}`) return { id: U, displayName: 'Alex', userPrincipalName: 'alex@example.test' };
    if (p.startsWith('/v1.0/deviceManagement/roleAssignments/')) return { roleDefinition: def };
    if (p.startsWith(`/v1.0/groups/${SCOPEG}`)) return { displayName: 'Devices - East' };
    throw Object.assign(new Error('denied'), { status: 403 });
  },
});
const principals = () => principalMap(U, new Set([G1]), [G1, G2], new Map([[G1, 'sg-intune-helpdesk'], [G2, 'sg-nested']]));

test('Intune: only assignments whose members include the user or one of its groups, with role, scope and permissions', async () => {
  const api = graph();
  const { rows } = await intuneRoles(api, principals());
  assert.deepEqual(rows.map(r => r.name), ['Help Desk Operator', 'Help Desk Operator']);
  const [a, b] = rows;
  assert.equal(a.assignment, 'Through sg-intune-helpdesk'); assert.equal(a.scopeName, 'Groups: Devices - East');
  assert.equal(b.assignment, 'Through sg-nested (nested group)'); assert.equal(b.scopeName, 'All users and all devices');
  assert.equal(a.source, 'intuneRoles'); assert.equal(a.kind, 'Role'); assert.equal(a.builtIn, true);
  assert.deepEqual(a.permissions, ['Microsoft.Intune_ManagedDevices_Read', 'Microsoft.Intune_RemoteTasks_Reboot']);
  assert.ok(!api.calls.some(c => c.includes('/ia2')), 'role definition is only read for matched assignments');
});

test('Intune: an unreadable role definition keeps the row and says why', async () => {
  const { rows } = await intuneRoles(graph({ 'roleAssignments/ia1': 403 }), principals());
  assert.match(rows[0].name, /name not readable/); assert.match(rows[0].detail, /Role definition not read/);
});

test('Defender XDR: direct user assignment from the beta unified RBAC endpoint', async () => {
  const { rows } = await defenderRoles(graph(), principals());
  assert.equal(rows.length, 1);
  assert.equal(rows[0].name, 'Security Operator'); assert.equal(rows[0].assignment, 'Direct'); assert.equal(rows[0].scopeName, 'All data sources');
  assert.equal(rows[0].builtIn, false); assert.equal(rows[0].source, 'defenderRoles');
});

test('intunePermissions reads both nesting shapes', () => {
  assert.deepEqual(intunePermissions(def), ['Microsoft.Intune_ManagedDevices_Read', 'Microsoft.Intune_RemoteTasks_Reboot']);
  assert.deepEqual(intunePermissions({ rolePermissions: [{ allowedResourceActions: ['x'] }] }), ['x']);
});

const range = { from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z' };
test('Investigate report lists Intune and Defender roles live when beta is on', async () => {
  const r = await liveReport(graph(), U, 'user', range, { tenant: 'test', beta: true });
  const planes = r.policies.filter(p => p.kind === 'Role').map(p => p.source);
  assert.equal(planes.filter(s => s === 'intuneRoles').length, 2);
  assert.equal(planes.filter(s => s === 'defenderRoles').length, 1);
  assert.ok(r.sources.some(s => s.id === 'intuneRoles') && r.sources.some(s => s.id === 'defenderRoles'));
});

test('Without Graph beta, Defender XDR roles are marked unavailable and never called; Intune still reads', async () => {
  const api = graph();
  const r = await liveReport(api, U, 'user', range, { tenant: 'test', beta: false });
  assert.ok(!api.calls.some(c => c.includes('roleManagement/defender')));
  assert.ok(r.unavailable.some(u => u.source === 'Defender XDR roles' && /ENABLE_GRAPH_BETA/.test(u.reason)));
  assert.equal(r.policies.filter(p => p.source === 'intuneRoles').length, 2);
});

test('A 403 on Intune roles goes to Not available, not a failure', async () => {
  const r = await liveReport(graph({ 'deviceManagement/roleAssignments': 403 }), U, 'user', range, { tenant: 'test', beta: true });
  assert.ok(r.unavailable.some(u => u.source.startsWith('Intune roles')));
  assert.ok(!r.partialReasons.some(p => p.source.startsWith('Intune roles')));
});

test('Service principals skip both planes', async () => {
  const api = graph();
  api.request = async p => { if (p === `/v1.0/servicePrincipals/${U}`) return { id: U, displayName: 'App', appId: OTHER }; throw Object.assign(new Error('denied'), { status: 403 }); };
  await liveReport(api, U, 'application', range, { tenant: 'test', beta: true });
  assert.ok(!api.calls.some(c => c.includes('deviceManagement/roleAssignments') || c.includes('roleManagement/defender')));
});

test('My access adds Intune and Defender XDR role rows', async () => {
  const groups = [{ id: G1, name: 'sg-intune-helpdesk', kind: 'Security', membership: 'Direct' }, { id: G2, name: 'sg-nested', kind: 'Security', membership: 'Transitive' }];
  const r = await myRoles(graph({ 'roleManagement/directory': 403, providers: 403 }), { id: U }, groups, { tenant: 't', beta: true, maxSubscriptions: 0 });
  const kinds = r.rows.map(x => x.kind);
  assert.equal(kinds.filter(k => k === 'Intune role').length, 2);
  assert.equal(kinds.filter(k => k === 'Defender XDR role').length, 1);
  assert.ok(r.rows.some(x => x.kind === 'Intune role' && x.source === 'Group: sg-nested (nested group)'));
  assert.ok(ROLE_KINDS.includes('Intune role') && ROLE_KINDS.includes('Defender XDR role'));
});

test('Admin roles table labels the plane and the consent script grants exactly the three read scopes', () => {
  const app = read('public/app.js');
  assert.match(app, /intuneRoles: 'Intune', defenderRoles: 'Defender XDR'/);
  const ps = read('Grant-E360RoleScopes.ps1');
  assert.match(ps, /\$ScopeNames = @\('DeviceManagementRBAC\.Read\.All', 'RoleManagement\.Read\.Defender', 'RoleManagement\.Read\.All'\)/);
  assert.match(ps, /00000000-0000-4000-8000-0000000000a3/);
  assert.doesNotMatch(ps, /admin-consent --id|ReadWrite/);
});
