import test from 'node:test';
import assert from 'node:assert/strict';
import { legacyAuthFindings, phishingFindings, standingFindings, caGapFindings, tier0Users } from '../server/zero-trust.mjs';
import { tierHolders } from '../server/tier-breach.mjs';

const GA = 'r-ga';
const DEFS = [
  { id: GA, templateId: GA, displayName: 'Global Administrator', rolePermissions: [{ allowedResourceActions: ['microsoft.directory/roleAssignments/allProperties/allTasks'] }] },
  { id: 'r-sp', templateId: 'r-sp', displayName: 'SharePoint Administrator', rolePermissions: [{ allowedResourceActions: ['microsoft.office365.sharePoint/allEntities/allTasks'] }] },
  { id: 'r-rd', templateId: 'r-rd', displayName: 'Directory Readers', rolePermissions: [{ allowedResourceActions: ['microsoft.directory/users/standard/read'] }] },
];
const U = (id, extra = {}) => ({ '@odata.type': '#microsoft.graph.user', id, displayName: id, ...extra });
const all = { applications: { includeApplications: ['All'] } };

test('legacy auth passes only with an enabled all-users block of EAS and other clients', () => {
  const block = state => ({ displayName: 'Block legacy', state, grantControls: { builtInControls: ['block'] }, conditions: { ...all, users: { includeUsers: ['All'], excludeUsers: ['bg'] }, clientAppTypes: ['exchangeActiveSync', 'other'] } });
  assert.equal(legacyAuthFindings([block('enabled')]).count, 0);
  const r = legacyAuthFindings([block('enabledForReportingButNotEnforced')]);
  assert.equal(r.count, 1);
  assert.match(r.items[0].detail, /report-only/);
  assert.equal(legacyAuthFindings([]).count, 1);
});

test('Tier 0 admins need a phishing-resistant policy that targets them; roles, groups and exclusions count', () => {
  const holders = tierHolders(DEFS, [
    { roleDefinitionId: GA, principalId: 'alice', principal: U('alice'), directoryScopeId: '/' },
    { roleDefinitionId: GA, principalId: 'bob', principal: U('bob'), directoryScopeId: '/' },
    { roleDefinitionId: GA, principalId: 'g1', principal: { '@odata.type': '#microsoft.graph.group', id: 'g1', displayName: 'PIM GA' }, directoryScopeId: '/' },
    { roleDefinitionId: 'r-sp', principalId: 'sp-admin', principal: U('sp-admin'), directoryScopeId: '/' },
  ]);
  const admins = tier0Users({ holders, groupMembers: new Map([['g1', [U('carol')]]]) });
  assert.deepEqual(admins.map(a => a.id).sort(), ['alice', 'bob', 'carol'], 'Tier 1 holders are not in scope');
  const strong = { displayName: 'PR MFA admins', state: 'enabled', grantControls: { authenticationStrength: { allowedCombinations: ['fido2', 'windowsHelloForBusiness', 'x509CertificateMultiFactor'] } }, conditions: { ...all, users: { includeRoles: [GA], excludeUsers: ['bob'] } } };
  const weak = { displayName: 'MFA all', state: 'enabled', grantControls: { authenticationStrength: { allowedCombinations: ['fido2', 'password,microsoftAuthenticatorPush'] } }, conditions: { ...all, users: { includeUsers: ['All'] } } };
  const r = phishingFindings([strong, weak], admins);
  assert.deepEqual(r.items.map(i => i.text), ['bob']);
  assert.equal(phishingFindings([weak], admins).count, 3, 'a strength that allows push is not phishing resistant');
});

test('standing privilege lists permanent active Tier 0 and Tier 1 users and groups, not eligible, timed, Tier 2, apps or break-glass', () => {
  const inst = (principalId, roleDefinitionId, extra = {}) => ({ principalId, roleDefinitionId, directoryScopeId: '/', assignmentType: 'Assigned', principal: U(principalId), ...extra });
  const raw = { defs: DEFS, instances: [
    inst('perm-ga', GA), inst('perm-sp', 'r-sp'), inst('reader', 'r-rd'), inst('bg1', GA),
    inst('activated', GA, { assignmentType: 'Activated' }), inst('timed', GA, { endDateTime: '2027-01-01T00:00:00Z' }),
    inst('app', GA, { principal: { '@odata.type': '#microsoft.graph.servicePrincipal', displayName: 'app' } }),
  ] };
  const r = standingFindings(raw, new Set(['bg1']));
  assert.deepEqual(r.items.map(i => i.text), ['perm-ga', 'perm-sp']);
  assert.throws(() => standingFindings({ defs: DEFS, instances: null, instancesError: 'Forbidden' }), /Forbidden/);
});

test('CA gaps: risk and device signals must be in an enabled policy', () => {
  assert.equal(caGapFindings([]).count, 3);
  const r = caGapFindings([
    { state: 'enabled', conditions: { signInRiskLevels: ['high'] } },
    { state: 'enabledForReportingButNotEnforced', conditions: { userRiskLevels: ['high'] } },
    { state: 'enabled', grantControls: { builtInControls: ['compliantDevice', 'mfa'] }, conditions: {} },
  ]);
  assert.deepEqual(r.items.map(i => i.text), ['No user risk policy']);
  assert.match(r.items[0].detail, /report-only/);
});
