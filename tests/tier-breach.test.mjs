import test from 'node:test';
import assert from 'node:assert/strict';
import { tier0Holders, tierBreaches, tierAssessment, tierHolders, readTierAssessment as readTierBreach } from '../server/tier-breach.mjs';

const T0 = { id: 'r-pra', displayName: 'Privileged Role Administrator', rolePermissions: [{ allowedResourceActions: ['microsoft.directory/roleAssignments/allProperties/allTasks'] }] };
const T2 = { id: 'r-reader', displayName: 'Directory Readers', rolePermissions: [{ allowedResourceActions: ['microsoft.directory/users/standard/read'] }] };
const U = (id, extra = {}) => ({ '@odata.type': '#microsoft.graph.user', id, displayName: id, ...extra });

test('only Tier 0 roles make a holder; scope and eligibility are kept', () => {
  const h = tier0Holders([T0, T2], [
    { roleDefinitionId: 'r-pra', principalId: 'a', principal: U('a'), directoryScopeId: '/' },
    { roleDefinitionId: 'r-reader', principalId: 'b', principal: U('b'), directoryScopeId: '/' },
    { roleDefinitionId: 'r-pra', principalId: 'c', principal: U('c'), directoryScopeId: '/', eligible: true },
  ]);
  assert.deepEqual([...h.keys()].sort(), ['a', 'c']);
});

test('synced admins, non-Tier 0 group owners and app owners are breaches; Tier 0 owners are not', () => {
  const holders = new Map([
    ['syncer', { principal: U('syncer'), tier: 0, roles: new Map([[0, new Set(['Global Administrator'])]]) }],
    ['cloud', { principal: U('cloud'), tier: 0, roles: new Map([[0, new Set(['Global Administrator'])]]) }],
    ['g1', { principal: { '@odata.type': '#microsoft.graph.group', id: 'g1', displayName: 'PIM-GA' }, tier: 0, roles: new Map([[0, new Set(['Global Administrator'])]]) }],
    ['sp1', { principal: { '@odata.type': '#microsoft.graph.servicePrincipal', id: 'sp1', appId: 'app1', displayName: 'Automation' }, tier: 0, roles: new Map([[0, new Set(['Privileged Role Administrator'])]]) }],
  ]);
  const r = tierBreaches({
    holders,
    users: new Map([['syncer', U('syncer', { onPremisesSyncEnabled: true })], ['cloud', U('cloud', { onPremisesSyncEnabled: null })]]),
    groupMembers: new Map([['g1', [U('member', { onPremisesSyncEnabled: true })]]]),
    owners: new Map([['g1', [U('cloud'), U('helpdesk')]], ['sp1', [U('dev')]]]),
  });
  const texts = r.items.map(i => i.text);
  assert.deepEqual(texts.slice(0, 2).sort(), ['member', 'syncer'], 'synced admins first');
  assert.ok(texts.includes('dev') && texts.includes('helpdesk'));
  assert.ok(!texts.includes('cloud'), 'a Tier 0 owner is not a breach');
  assert.equal(r.count, 4);
  assert.match(r.note, /principal\(s\) hold a Tier 0/);
});

test('reads only Graph v1.0 role, group, app and user endpoints, and never writes', async () => {
  const calls = [];
  const data = {
    roleDefinitions: [T0],
    roleAssignments: [{ roleDefinitionId: 'r-pra', principalId: 'g1', directoryScopeId: '/', principal: { '@odata.type': '#microsoft.graph.group', id: 'g1', displayName: 'Admins' } }],
    roleEligibilitySchedules: [],
    transitiveMembers: [U('m1', { onPremisesSyncEnabled: true })],
    owners: [U('o1')],
  };
  const pick = url => Object.entries(data).find(([k]) => url.includes(`/${k}`))?.[1] ?? [];
  const api = {
    pages: async (url, opts) => { calls.push([url, opts]); return { rows: pick(url) }; },
    request: async (url, opts) => { calls.push([url, opts]); return {}; },
  };
  const r = (await readTierBreach(api)).t0;
  assert.equal(r.count, 2);
  for (const [url, opts] of calls) {
    assert.match(url, /^\/v1\.0\/(roleManagement\/directory|groups|servicePrincipals|applications|users)/, url);
    assert.ok(!opts?.method || opts.method === 'GET', url);
  }
});

const T1 = { id: 'r-intune', displayName: 'SharePoint Administrator', rolePermissions: [{ allowedResourceActions: ['microsoft.office365.sharePoint/allEntities/allTasks'] }] };

test('Tier 1 roles are assessed on their own: synced holders and Tier 2 owners; Tier 0 owners are allowed', () => {
  const holders = tierHolders([T0, T1], [
    { roleDefinitionId: 'r-intune', principalId: 'ia', principal: U('ia'), directoryScopeId: '/' },
    { roleDefinitionId: 'r-intune', principalId: 'g2', principal: { '@odata.type': '#microsoft.graph.group', id: 'g2', displayName: 'Intune admins' }, directoryScopeId: '/' },
    { roleDefinitionId: 'r-pra', principalId: 'boss', principal: U('boss'), directoryScopeId: '/' },
  ]);
  assert.equal(holders.get('ia').tier, 1);
  const r = tierAssessment({ holders, users: new Map([['ia', U('ia', { onPremisesSyncEnabled: true })]]), owners: new Map([['g2', [U('boss'), U('intern')]]]) });
  assert.deepEqual(r.t1.items.map(i => i.text).sort(), ['ia', 'intern']);
  assert.match(r.t1.items.find(i => i.text === 'intern').detail, /Tier 2 \(no admin role\)/);
  assert.equal(r.t0.count, 0);
});

test('Tier 2 separation lists admin accounts that also have a mailbox or Teams', () => {
  const holders = tierHolders([T0, T1], [
    { roleDefinitionId: 'r-pra', principalId: 'a', principal: U('a'), directoryScopeId: '/' },
    { roleDefinitionId: 'r-intune', principalId: 'b', principal: U('b'), directoryScopeId: '/' },
  ]);
  const plans = on => [{ service: 'exchange', capabilityStatus: on ? 'Enabled' : 'Deleted' }, { service: 'TeamspaceAPI', capabilityStatus: on ? 'Enabled' : 'Suspended' }];
  const r = tierAssessment({ holders, users: new Map([['a', U('a', { assignedPlans: plans(true) })], ['b', U('b', { assignedPlans: plans(false) })]]) });
  assert.equal(r.separation.count, 1);
  assert.match(r.separation.items[0].detail, /Tier 0 admin .*Exchange Online mailbox and Microsoft Teams/);
});
