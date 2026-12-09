// Tier assessment (Security hardening), Enterprise Access Model rules: an identity may only be controlled from its own
// tier or a more privileged one, and admin work is done with a separate admin account. Read live with the viewer's own
// delegated token, scopes Entity 360 already holds (RoleManagement.Read.Directory, GroupMember.Read.All,
// Application.Read.All, User.Read.All). Nothing is stored, nothing is written.
//   Tier 0 breach / Tier 1 breach, for Entra roles of that tier (active or PIM eligible):
//     1. held by an account synced from on-premises AD, directly or through a role-assignable group;
//     2. held by a group whose owners are in a less privileged tier (an owner can add members, themselves included);
//     3. held by an app or service principal whose owners are in a less privileged tier (an owner can add a credential).
//   Tier 2 separation: a Tier 0 or Tier 1 admin account that is also an everyday account (Exchange or Teams licensed),
//     so phishing mail or a Teams message reaches the admin session.
import { classifyRole } from './tiers.mjs';
import { describeError } from './model.mjs';

const E = 'https://entra.microsoft.com/#view/';
export const TIER_LINKS = {
  user: id => `${E}Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}`,
  licenses: id => `${E}Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/Licenses/userId/${id}`,
  group: id => `${E}Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Owners/groupId/${id}`,
  sp: (id, appId) => `${E}Microsoft_AAD_IAM/ManagedAppMenuBlade/~/Owners/objectId/${id}/appId/${appId}`,
  roles: `${E}Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles`,
};
export const OWNER_LIMIT = 40; // groups and apps checked for owners in one run, most privileged first
export const USER_LIMIT = 150; // admin user accounts read for sync state and licences in one run
// Service plans that make an account an everyday productivity account (assignedPlans[].service).
export const DAILY_USE_SERVICES = { exchange: 'Exchange Online mailbox', TeamspaceAPI: 'Microsoft Teams' };

const kind = o => String(o?.['@odata.type'] || '').replace('#microsoft.graph.', '');
const name = o => o?.displayName || o?.userPrincipalName || o?.appId || o?.id;
const TIER = { 0: 'Tier 0', 1: 'Tier 1' };

// roleDefinitions + assignments -> holders of Tier 0 or Tier 1 roles: Map id -> { principal, tier, roles: Map tier -> Set }
export function tierHolders(definitions, assignments) {
  const defs = new Map(definitions.map(d => [d.id, d]));
  const holders = new Map();
  for (const a of assignments) {
    const def = defs.get(a.roleDefinitionId) || a.roleDefinition;
    if (!def || !a.principal) continue;
    const actions = (def.rolePermissions || []).flatMap(p => p.allowedResourceActions || []);
    const t = classifyRole('entra', actions, { scope: a.directoryScopeId || '/' }).tier;
    if (t !== 0 && t !== 1) continue;
    const h = holders.get(a.principalId) || { principal: a.principal, tier: t, roles: new Map(), roleIds: new Set() };
    if (t === 0) h.roleIds.add(def.templateId || a.roleDefinitionId);
    h.tier = Math.min(h.tier, t);
    if (!h.roles.has(t)) h.roles.set(t, new Set());
    h.roles.get(t).add(def.displayName);
    holders.set(a.principalId, h);
  }
  return holders;
}
export const tier0Holders = (d, a) => new Map([...tierHolders(d, a)].filter(([, h]) => h.tier === 0));

// Effective tier of every principal: its own roles, or the roles of a group it is a member of.
export function effectiveTiers(holders, groupMembers) {
  const eff = new Map(); // id -> { tier, via }
  const set = (id, tier, via) => { const cur = eff.get(id); if (!cur || tier < cur.tier) eff.set(id, { tier, via }); };
  for (const [id, h] of holders) set(id, h.tier, null);
  for (const [gid, members] of groupMembers) { const g = holders.get(gid); if (g) for (const m of members) set(m.id, g.tier, gid); }
  return eff;
}

// The findings from what was read. Pure: data in, findings out. Returns { t0, t1, separation }.
export function tierAssessment({ holders, groupMembers = new Map(), owners = new Map(), users = new Map() }) {
  const eff = effectiveTiers(holders, groupMembers);
  const roleText = (h, t) => [...(h.roles.get(t) || [])].sort().join(', ');
  const viaText = (id, t) => { const e = eff.get(id); if (!e?.via) return roleText(holders.get(id), t); const g = holders.get(e.via); return `${roleText(g, t)} through group ${name(g.principal)}`; };
  const out = {};
  for (const t of [0, 1]) {
    const items = [];
    for (const [id, e] of eff) {
      if (e.tier !== t) continue;
      const m = (groupMembers.get(e.via) || []).find(x => x.id === id), u = m || users.get(id) ? { ...m, ...users.get(id) } : null;
      if (!u || (kind(u) && kind(u) !== 'user') || !u.onPremisesSyncEnabled) continue;
      items.push({ kind: 'synced', text: name(u), detail: `Synced from on-premises AD and holds ${TIER[t]}: ${viaText(id, t)}. Use a cloud-only admin account instead.`, link: TIER_LINKS.user(id) });
    }
    for (const [id, list] of owners) {
      const h = holders.get(id);
      if (!h || h.tier !== t) continue;
      const k = kind(h.principal);
      for (const o of list) {
        const ot = eff.get(o.id)?.tier;
        if (ot != null && ot <= t) continue;
        const what = k === 'group' ? `group ${name(h.principal)}` : `app ${name(h.principal)}`;
        items.push({ kind: k === 'group' ? 'group-owner' : 'app-owner', text: name(o), detail: `Owns ${what}, which holds ${TIER[t]} (${roleText(h, t)}), but is ${ot == null ? 'Tier 2 (no admin role)' : TIER[ot]} itself. ${k === 'group' ? 'An owner can add members, including themselves.' : 'An owner can add a credential and sign in as the app.'}`,
          link: k === 'group' ? TIER_LINKS.group(id) : TIER_LINKS.sp(id, h.principal.appId) });
      }
    }
    const order = { synced: 0, 'app-owner': 1, 'group-owner': 2 };
    items.sort((a, b) => order[a.kind] - order[b.kind] || String(a.text).localeCompare(String(b.text)));
    const n = k => items.filter(i => i.kind === k).length;
    const count = [...eff.values()].filter(e => e.tier === t).length;
    out[`t${t}`] = { count: items.length, items: items.map(({ kind: _k, ...i }) => i),
      note: `${count} principal(s) hold a ${TIER[t]} Entra role (active or eligible), directly or through a group. ${n('synced')} synced, ${n('app-owner')} app owner(s) and ${n('group-owner')} group owner(s) from a less privileged tier.` };
  }
  const sep = [];
  for (const [id, e] of eff) {
    const u = users.get(id);
    if (!u || (kind(u) && kind(u) !== 'user')) continue;
    const daily = [...new Set((u.assignedPlans || []).filter(p => p.capabilityStatus === 'Enabled' && DAILY_USE_SERVICES[p.service]).map(p => DAILY_USE_SERVICES[p.service]))];
    if (!daily.length) continue;
    sep.push({ tier: e.tier, text: name(u), detail: `${TIER[e.tier]} admin (${viaText(id, e.tier)}) that is also an everyday account: ${daily.join(' and ')}. Give the admin role to a separate cloud-only account with no mailbox or Teams.`, link: TIER_LINKS.licenses(id) });
  }
  sep.sort((a, b) => a.tier - b.tier || String(a.text).localeCompare(String(b.text)));
  out.separation = { count: sep.length, items: sep.map(({ tier: _t, ...i }) => i), note: `Tier 0 and Tier 1 admin user accounts checked for an enabled Exchange Online or Teams service plan.` };
  return out;
}
// Tier 0 only, for callers that want the original single finding.
export const tierBreaches = data => tierAssessment(data).t0;

export async function readTierAssessment(api) {
  const notes = [];
  const [defs, active, eligible] = await Promise.all([
    api.pages('/v1.0/roleManagement/directory/roleDefinitions?$select=id,templateId,displayName,rolePermissions').then(r => r.rows),
    api.pages('/v1.0/roleManagement/directory/roleAssignments?$expand=principal').then(r => r.rows),
    api.pages('/v1.0/roleManagement/directory/roleEligibilitySchedules?$expand=principal').then(r => r.rows).catch(e => { notes.push(`PIM eligibility not read: ${describeError(e)}`); return []; }),
  ]);
  const holders = tierHolders(defs, [...active, ...eligible]);
  const groupMembers = new Map(), owners = new Map(), users = new Map();
  const ordered = [...holders.entries()].sort((a, b) => a[1].tier - b[1].tier || (b[1].roles.get(b[1].tier)?.size || 0) - (a[1].roles.get(a[1].tier)?.size || 0));
  const checkable = ordered.filter(([, h]) => ['group', 'servicePrincipal'].includes(kind(h.principal)));
  if (checkable.length > OWNER_LIMIT) notes.push(`Owners checked for the first ${OWNER_LIMIT} of ${checkable.length} Tier 0 and Tier 1 groups and apps.`);
  await Promise.all(checkable.slice(0, OWNER_LIMIT).map(async ([id, h]) => {
    try {
      if (kind(h.principal) === 'group') {
        const [m, o] = await Promise.all([
          api.pages(`/v1.0/groups/${id}/transitiveMembers?$select=id,displayName,userPrincipalName,onPremisesSyncEnabled`).then(r => r.rows),
          api.pages(`/v1.0/groups/${id}/owners?$select=id,displayName,userPrincipalName`).then(r => r.rows),
        ]);
        groupMembers.set(id, m); owners.set(id, o);
      } else {
        const sp = await api.request(`/v1.0/servicePrincipals/${id}?$select=id,appId,displayName`);
        h.principal = { ...h.principal, ...sp };
        const list = await api.pages(`/v1.0/servicePrincipals/${id}/owners?$select=id,displayName,userPrincipalName`).then(r => r.rows);
        const app = await api.pages(`/v1.0/applications(appId='${sp.appId}')/owners?$select=id,displayName,userPrincipalName`).then(r => r.rows).catch(() => []);
        owners.set(id, [...new Map([...list, ...app].map(o => [o.id, o])).values()]);
      }
    } catch (e) { notes.push(`${name(h.principal)}: ${describeError(e)}`); }
  }));
  const eff = effectiveTiers(holders, groupMembers);
  const userIds = [...eff.entries()].filter(([id, e]) => { const p = holders.get(id)?.principal || (groupMembers.get(e.via) || []).find(m => m.id === id); return !kind(p) || kind(p) === 'user'; })
    .sort((a, b) => a[1].tier - b[1].tier).map(([id]) => id);
  if (userIds.length > USER_LIMIT) notes.push(`Sync state and licences read for the first ${USER_LIMIT} of ${userIds.length} admin accounts.`);
  await Promise.all(userIds.slice(0, USER_LIMIT).map(id => api.request(`/v1.0/users/${id}?$select=id,displayName,userPrincipalName,onPremisesSyncEnabled,assignedPlans`)
    .then(u => users.set(id, { '@odata.type': '#microsoft.graph.user', ...u }), e => notes.push(`${id}: ${describeError(e)}`))));
  const result = tierAssessment({ holders, groupMembers, owners, users });
  if (notes.length) for (const r of Object.values(result)) r.note = `${r.note} ${notes.join(' ')}`;
  // What the Zero Trust checks reuse (server/zero-trust.mjs). Not enumerable, so it never reaches the page.
  let instances = null, instancesError = null;
  try { instances = (await api.pages('/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal')).rows; }
  catch (e) { instancesError = describeError(e); }
  Object.defineProperty(result, 'raw', { value: { defs, holders, groupMembers, users, instances, instancesError }, enumerable: false });
  return result;
}
export const readTierBreach = api => readTierAssessment(api);
