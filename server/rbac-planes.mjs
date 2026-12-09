// Intune and Defender XDR role assignments for one identity, read live through Microsoft Graph with the viewer's own
// delegated token (nothing is cached or collected in the background).
//   Intune RBAC          GET /v1.0/deviceManagement/roleAssignments          DeviceManagementRBAC.Read.All
//   Defender XDR (URBAC) GET /beta/roleManagement/defender/roleAssignments   RoleManagement.Read.Defender
// Intune assigns roles to Entra groups only; Defender unified RBAC to users or groups. A row names the principal that
// matched: the identity itself, a direct group, or a group it reaches through nesting.
import { describeError, GUID } from './model.mjs';
import { permissionSummary } from './bucket2.mjs';

export const INTUNE_RBAC_SCOPE = 'DeviceManagementRBAC.Read.All';
export const DEFENDER_RBAC_SCOPE = 'RoleManagement.Read.Defender';
export const INTUNE_ROLES_LINK = 'https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/RolesLandingMenuBlade/~/roles';
export const DEFENDER_ROLES_LINK = 'https://security.microsoft.com/mtp_roles';

const SCOPE_TYPE = { allDevices: 'All devices', allLicensedUsers: 'All users', allDevicesAndLicensedUsers: 'All users and all devices' };

// principals: Map of id (lowercase) -> { label: 'Direct' | group name, nested: boolean }
export function principalMap(id, directGroupIds, groupIds, groupNames) {
  const m = new Map([[String(id).toLowerCase(), { label: 'Direct', nested: false }]]);
  for (const g of groupIds) {
    const key = String(g).toLowerCase();
    if (!m.has(key)) m.set(key, { label: groupNames.get(g) || g, nested: !directGroupIds.has(g) });
  }
  return m;
}
const viaText = p => p.label === 'Direct' ? 'Direct' : `Through ${p.label}${p.nested ? ' (nested group)' : ''}`;
const firstMatch = (ids, principals) => (ids || []).map(x => String(x).toLowerCase()).find(x => principals.has(x));

// Intune role definitions nest actions one level deeper than Entra: rolePermissions[].resourceActions[].allowedResourceActions.
export function intunePermissions(def) {
  const actions = (def?.rolePermissions || []).flatMap(p => [...(p.allowedResourceActions || []), ...(p.resourceActions || []).flatMap(a => a.allowedResourceActions || [])]);
  return [...new Set(actions)];
}

async function groupName(api, gid, cache) {
  if (!cache.has(gid)) cache.set(gid, GUID.test(gid) ? api.request(`/v1.0/groups/${gid}?$select=displayName`).then(g => g.displayName || gid, () => gid) : Promise.resolve(gid));
  return cache.get(gid);
}

export async function intuneRoles(api, principals) {
  const list = await api.pages('/v1.0/deviceManagement/roleAssignments');
  const rows = [], names = new Map();
  for (const a of list.rows || []) {
    const hit = firstMatch(a.members, principals);
    if (!hit) continue;
    let def = null, defNote = '';
    try { def = (await api.request(`/v1.0/deviceManagement/roleAssignments/${a.id}?$expand=roleDefinition`)).roleDefinition || null; }
    catch (e) { defNote = describeError(e); }
    const scopeIds = a.resourceScopes || a.scopeMembers || [];
    const scope = SCOPE_TYPE[a.scopeType] || (scopeIds.length ? `Groups: ${(await Promise.all(scopeIds.slice(0, 10).map(g => groupName(api, g, names)))).join(', ')}${scopeIds.length > 10 ? ` and ${scopeIds.length - 10} more` : ''}` : 'Not returned');
    const permissions = def ? intunePermissions(def) : null;
    rows.push({
      id: `intune-${a.id}`, name: def?.displayName || `Role in assignment "${a.displayName || a.id}" (name not readable)`, kind: 'Role', builtIn: def ? def.isBuiltIn ?? null : null,
      status: 'Active', assignment: viaText(principals.get(hit)), scopeName: scope,
      detail: `Intune role assignment "${a.displayName || a.id}". Applies to: ${scope}.${defNote ? ` Role definition not read: ${defNote}.` : ''}`,
      permissions, permissionText: permissions ? permissionSummary(permissions) : 'Not returned',
      source: 'intuneRoles', link: INTUNE_ROLES_LINK, linkLabel: 'Open Intune roles', evidence: { assignment: a, roleDefinition: def },
    });
  }
  return { rows, truncated: Boolean(list.truncated) };
}

export async function defenderRoles(api, principals) {
  const list = await api.pages('/beta/roleManagement/defender/roleAssignments?$expand=roleDefinition');
  const rows = [];
  for (const a of list.rows || []) {
    const hit = firstMatch(a.principalIds, principals);
    if (!hit) continue;
    const def = a.roleDefinition || null;
    const actions = def ? [...new Set((def.rolePermissions || []).flatMap(p => p.allowedResourceActions || []))] : null;
    const apps = (a.appScopeIds || []).filter(x => x && x !== '/');
    const scope = apps.length ? `Data sources: ${apps.join(', ')}` : 'All data sources';
    rows.push({
      id: `defender-${a.id}`, name: def?.displayName || a.displayName || a.roleDefinitionId || 'Unnamed role', kind: 'Role', builtIn: def ? def.isBuiltIn ?? null : null,
      status: 'Active', assignment: viaText(principals.get(hit)), scopeName: scope,
      detail: `Defender XDR unified RBAC assignment "${a.displayName || a.id}". ${scope}.`,
      permissions: actions, permissionText: actions ? permissionSummary(actions) : 'Not returned',
      source: 'defenderRoles', link: DEFENDER_ROLES_LINK, linkLabel: 'Open Defender roles', evidence: a,
    });
  }
  return { rows, truncated: Boolean(list.truncated) };
}
