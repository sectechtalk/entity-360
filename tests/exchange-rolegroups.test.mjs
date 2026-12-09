// TENANT > Exchange role groups and Exchange role group members (server/pages/exchange.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadPage } from '../server/bucket5.mjs';
import { pageHtml, newFilterStore } from '../public/bucket5.js';
import { groupType, parseRoleGroups, readRoleGroups, ROLE_GROUP_SCRIPT, PS_MEMBERS, PS_ROLE_GROUPS } from '../server/pages/exchange.mjs';

function fakeApi(fixtures = {}) {
  const calls = [];
  const hit = u => Object.entries(fixtures).find(([k]) => u.includes(k))?.[1];
  return { calls,
    request: async u => { calls.push(u); const f = hit(u); if (f instanceof Error) throw f; return f ?? {}; },
    pages: async u => { calls.push(u); const f = hit(u); if (f instanceof Error) throw f; return { rows: f?.value || f || [] }; } };
}

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const h = { esc, external: (u, l) => `<a class="btn" href="${u}">${esc(l)}</a>`, emptyBox: t => `<div class="inline-empty">${esc(t)}</div>` };
const on = { enabled: true, cloud: false, platform: 'win32' };
const live = { status: 'live', groups: [
  { name: 'Organization Management', roles: ['Mail Recipients', 'Role Management'], capabilities: [], membersRead: true, members: [{ name: 'Megan Bowen', type: 'UserMailbox', address: 'megan@contoso.test', id: 'u1' }] },
  { name: 'Lab Help Desk', roles: ['Mail Recipients'], capabilities: [], membersRead: true, members: [] },
  { name: 'TenantAdmins_1234', roles: ['Role Management'], capabilities: ['Partner_Managed'], membersRead: false, membersError: 'denied', members: [] },
] };
const exchange = (out = live, seen = {}) => ({ config: on, viewerUpn: 'viewer@contoso.test', getToken: async () => 'EXO-TOKEN', run: async (input, opts) => { Object.assign(seen, { input, opts }); return JSON.stringify(out); } });

test('built-in, custom and Microsoft-managed role groups are told apart', () => {
  assert.equal(groupType('Organization Management'), 'Built-in');
  assert.equal(groupType('view-only organization management'), 'Built-in');
  assert.equal(groupType('Lab Help Desk'), 'Custom');
  assert.equal(groupType('TenantAdmins_1234', ['Partner_Managed']), 'Microsoft managed (Entra role)');
});

test('role groups page builds groups and roles from Graph role assignments', async () => {
  const api = fakeApi({
    'exchange/roleDefinitions': [{ id: 'd1', displayName: 'Mail Recipients' }, { id: 'd2', displayName: 'Role Management' }],
    'exchange/roleAssignments': [
      { principalId: '/RoleGroups/Organization Management', roleDefinitionId: 'd2' }, { principalId: '/RoleGroups/Organization Management', roleDefinitionId: 'd1' },
      { principalId: '/RoleGroups/Lab Help Desk', roleDefinitionId: 'd1' }, { principalId: '/RoleAssignmentPolicies/Default Role Assignment Policy', roleDefinitionId: 'd1' }],
  });
  const d = await loadPage(api, 't-exo-rolegroups', { exchange: exchange() });
  const [t, ps] = d.tables;
  assert.deepEqual(t.rows.map(r => [r[0].text, r[1].text, r[2], r[3].text]), [['Lab Help Desk', 'Custom', 1, 'Mail Recipients'], ['Organization Management', 'Built-in', 2, 'Mail Recipients, Role Management']]);
  assert.match(t.note, /2 role groups: 1 built-in, 1 custom\./);
  assert.ok(api.calls.every(u => u.startsWith('/beta/roleManagement/exchange/')));
  assert.equal(ps.guides[0].code, PS_ROLE_GROUPS);
  assert.match(pageHtml('t-exo-rolegroups', { data: d }, h), /Get-RoleGroup -ResultSize Unlimited/);
});

test('role groups page falls back to Exchange PowerShell when Graph is not consented', async () => {
  const seen = {};
  const api = fakeApi({ 'exchange/roleDefinitions': Object.assign(new Error('Forbidden'), { status: 403 }) });
  const d = await loadPage(api, 't-exo-rolegroups', { exchange: exchange(live, seen) });
  assert.ok(d.notes.some(n => /RoleManagement\.Read\.All/.test(n)));
  assert.equal(seen.input.members, false);
  assert.equal(d.tables[0].rows.length, 3);
  assert.match(d.tables[0].note, /Get-RoleGroup/);
});

test('members page lists each member, empty groups and groups it could not read', async () => {
  const seen = {};
  const d = await loadPage(fakeApi(), 't-exo-members', { exchange: exchange(live, seen) });
  assert.equal(seen.input.exchangeToken, 'EXO-TOKEN');
  assert.equal(seen.input.members, true);
  assert.equal(seen.opts.script, ROLE_GROUP_SCRIPT);
  const [t, ps] = d.tables;
  assert.deepEqual(t.rows.map(r => [r[0].text, typeof r[2] === 'string' ? r[2] : r[2].text]), [['Lab Help Desk', 'No members'], ['Organization Management', 'Megan Bowen'], ['TenantAdmins_1234', 'Not read']]);
  assert.deepEqual(t.rows[1].slice(3), ['UserMailbox', 'megan@contoso.test']);
  assert.match(t.note, /3 role groups, 1 memberships, 1 groups with no members/);
  assert.equal(ps.guides[0].code, PS_MEMBERS);
  const html = pageHtml('t-exo-members', { data: d }, h);
  assert.match(html, /Get-RoleGroupMember/);
  assert.match(html, /<details class="b5-collapsed">/);
});

test('members page explains a missing Exchange token or a cloud host instead of failing', async () => {
  const noToken = { ...exchange(), getToken: async () => { throw Object.assign(new Error('consent_required'), { status: 400 }); } };
  const d = await loadPage(fakeApi(), 't-exo-members', { exchange: noToken });
  assert.equal(d.tables.length, 1);
  assert.ok(d.notes.some(n => /Grant-E360ExchangeScopes\.ps1 -ExchangeOnly -Apply/.test(n)));
  const cloud = await readRoleGroups({ ...exchange(), config: { enabled: false, cloud: true } }, { members: true });
  assert.equal(cloud.status, 'off');
});

test('script output is bounded and bad output becomes an error', () => {
  assert.equal(parseRoleGroups('not json').status, 'error');
  assert.equal(parseRoleGroups(JSON.stringify({ status: 'denied', message: 'x' })).status, 'denied');
  const r = parseRoleGroups('﻿' + JSON.stringify({ status: 'live', groups: [{ name: 'A', roles: 'One', members: { name: 'M', fallbackType: 'User' } }, { name: '' }] }));
  assert.equal(r.groups.length, 1);
  assert.deepEqual(r.groups[0].roles, ['One']);
  assert.equal(r.groups[0].members[0].type, 'User');
});

test('the role group script only reads', () => {
  const ps = readFileSync(ROLE_GROUP_SCRIPT, 'utf8');
  const cmdlets = [...ps.matchAll(/\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b/g)].map(m => m[1]);
  for (const c of cmdlets) assert.match(c, /^(Get|Connect|Disconnect|Import|Out|Select|Sort|ForEach|ConvertTo|ConvertFrom|Format)-/, c);
  for (const code of [PS_MEMBERS, PS_ROLE_GROUPS]) assert.doesNotMatch(code, /\b(Add|Remove|Set|New|Update)-(RoleGroup|ManagementRole|Mg)/);
});

test('role groups table has a sortable, searchable drop-down on every column', async () => {
  const api = fakeApi({
    'exchange/roleDefinitions': [{ id: 'd1', displayName: 'Mail Recipients' }, { id: 'd2', displayName: 'Role Management' }],
    'exchange/roleAssignments': [
      { principalId: '/RoleGroups/Organization Management', roleDefinitionId: 'd2' }, { principalId: '/RoleGroups/Organization Management', roleDefinitionId: 'd1' },
      { principalId: '/RoleGroups/Lab Help Desk', roleDefinitionId: 'd1' }, { principalId: '/RoleGroups/Records Management', roleDefinitionId: 'd2' }],
  });
  const d = await loadPage(api, 't-exo-rolegroups', { exchange: exchange() });
  assert.equal(d.tables[0].filters, true);
  const all = pageHtml('t-exo-rolegroups', { data: d }, h);
  for (const col of ['Role group', 'Type', 'Roles', 'Role names']) assert.match(all, new RegExp(`data-msel-header="${col}"`));
  assert.match(all, /Sort A→Z/); assert.match(all, /Sort Z→A/);
  assert.match(all, /Showing 3 of 3/);
  // Role names lists each role once as its own value, not the joined text.
  assert.match(all, /value="Role Management"/); assert.doesNotMatch(all, /value="Mail Recipients, Role Management"/);
  // Sort Z to A on Role group, and keep only groups holding Role Management.
  const fx = newFilterStore();
  fx.sort = { key: 't-exo-rolegroups.0', dir: 'desc' };
  fx.excluded['t-exo-rolegroups.3'] = new Set(['Mail Recipients']);
  const html = pageHtml('t-exo-rolegroups', { data: d }, { ...h, fx });
  const names = [...html.matchAll(/<tr><td><a class="btn" href="[^"]*">([^<]+)<\/a>/g)].map(m => m[1]);
  assert.deepEqual(names, ['Records Management', 'Organization Management']);
  assert.match(html, /Showing 2 of 3/);
  // Roles is a number, so it sorts 2 before 10.
  fx.excluded = {}; fx.sort = { key: 't-exo-rolegroups.2', dir: 'asc' };
  assert.match(pageHtml('t-exo-rolegroups', { data: d }, { ...h, fx }), /Showing 3 of 3/);
});

test('tables without filters: true keep their plain headers', async () => {
  const d = await loadPage(fakeApi(), 't-exo-members', { exchange: exchange() });
  assert.doesNotMatch(pageHtml('t-exo-members', { data: d }, h), /data-msel=/);
});

// The 37 role groups Get-RoleGroup returned in contoso.com on 2026-12-07.
test('Type matches the real tenant: 27 built-in, 4 Microsoft managed, 6 custom', () => {
  const builtIn = ['Organization Management', 'Compliance Management', 'Information Protection Investigators', 'Information Protection Readers',
    'Places Administrator', 'Privacy Management Administrators', 'Security Administrator', 'Security Reader', 'Privacy Management Investigators',
    'Privacy Management', 'Security Operator', 'View-Only Organization Management', 'Information Protection Analysts', 'Information Protection',
    'Insider Risk Management Investigators', 'Insider Risk Management Admins', 'Compliance Administrator', 'Discovery Management',
    'Recipient Management', 'Hygiene Management', 'Records Management', 'Information Protection Admins', 'Communication Compliance',
    'Communication Compliance Administrators', 'Communication Compliance Investigators', 'Insider Risk Management', 'Help Desk'];
  const managed = ['TenantAdmins_1447192018', 'GlobalReaders_893558050', 'SecurityAdmins_546468709', 'RIM-MailboxAdmins8b7c67dea89c4f5cafb1cb7e7cfe98de'];
  const custom = ['Lab Help Desk', 'Exchange Data Recovery role', 'Exchange Test Role Group 1', 'LAB-View Recipients (PIM)', 'LAB-Data Recovery (restore only)', 'LAB-Scoped Recipient Admins'];
  assert.equal(builtIn.length, 27);
  for (const n of builtIn) assert.equal(groupType(n), 'Built-in', n);
  for (const n of managed) assert.equal(groupType(n), 'Microsoft managed (Entra role)', n);
  for (const n of custom) assert.equal(groupType(n), 'Custom', n);
  // A custom group that only borrows a built-in word stays custom.
  assert.equal(groupType('Help Desk Tier 2'), 'Custom');
  assert.equal(groupType('Security Administrators Copy'), 'Custom');
});
