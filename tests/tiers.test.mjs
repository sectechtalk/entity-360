import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyRole, tierRow, azureActions, tierLabel } from '../server/tiers.mjs';

test('Entra role management actions are control plane', () => {
  const c = classifyRole('entra', ['microsoft.directory/roleAssignments/allProperties/allTasks'], { scope: '/' });
  assert.equal(c.tier, 0);
  assert.equal(c.label, 'Tier 0: Control plane');
});

test('Entra default member reads are user access', () => {
  assert.equal(classifyRole('entra', ['microsoft.directory/users/standard/read']).tier, 2);
});

test('Azure Reader is user access, not management plane', () => {
  assert.equal(classifyRole('azure', ['*/read'], { scope: '/*' }).tier, 2);
});

test('Azure Owner is control plane; notActions remove what they exclude', () => {
  assert.equal(classifyRole('azure', ['*'], { scope: '/*' }).tier, 0);
  const c = classifyRole('azure', ['*'], { scope: '/*', notActions: ['Microsoft.Authorization/*/Write', 'Microsoft.Authorization/*/Delete', 'Microsoft.Authorization/elevateAccess/Action'] });
  assert.ok(!c.services.includes('Authorization'));
});

test('Intune Graph action names (underscores) are normalised', () => {
  assert.equal(classifyRole('intune', ['Microsoft.Intune_Roles_Assign']).tier, 0);
  assert.equal(classifyRole('intune', ['Microsoft.Intune_Organization_Read']).tier, 2);
});

test('Defender wildcard classification patterns cover concrete actions', () => {
  assert.equal(classifyRole('defender', ['microsoft.xdr/configuration/security/manage']).tier, 0);
});

test('missing actions are Unclassified, never guessed', () => {
  assert.equal(classifyRole('entra', null).tier, null);
  assert.equal(tierLabel(null), 'Unclassified');
  assert.equal(azureActions('not json'), null);
});

test('tierRow reads Azure role definitions from the Resource Graph text', () => {
  const row = tierRow({ source: 'azure', evidence: { roleActions: JSON.stringify([{ actions: ['*/read'], notActions: [] }]) } });
  assert.equal(row.tier, 2);
  const entra = tierRow({ source: 'roles', permissions: ['microsoft.directory/conditionalAccessPolicies/create'], evidence: { directoryScopeId: '/' } });
  assert.equal(entra.tier, 0);
  const other = tierRow({ source: 'policies' });
  assert.equal(other.tier, undefined);
});
