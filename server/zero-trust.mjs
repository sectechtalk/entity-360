// Zero Trust identity checks (Security hardening), from Microsoft's Zero Trust identity deployment guidance:
// block legacy authentication, phishing-resistant MFA for privileged roles, no standing privilege, and Conditional
// Access that uses risk and device signals. Pure functions over what other reads already returned (Conditional Access
// policies, the tier assessment's role holders, PIM schedule instances). Nothing here calls Microsoft.
import { classifyRole } from './tiers.mjs';

const E = 'https://entra.microsoft.com/#view/';
export const ZT_LINKS = {
  caPolicies: `${E}Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies`,
  roles: `${E}Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles`,
  user: id => `${E}Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}`,
};
// Authentication strength combinations Microsoft counts as phishing resistant.
export const PHISHING_RESISTANT = new Set(['fido2', 'windowsHelloForBusiness', 'x509CertificateMultiFactor']);

const on = p => p.state === 'enabled';
const reportOnly = p => p.state === 'enabledForReportingButNotEnforced';
const users = p => p.conditions?.users || {};
const allUsers = p => (users(p).includeUsers || []).includes('All');
const allApps = p => (p.conditions?.applications?.includeApplications || []).includes('All');
const controls = p => p.grantControls?.builtInControls || [];
const any = (list, set) => (list || []).some(x => set.has(x));

// 1. Legacy authentication: an enabled policy for all users that blocks Exchange ActiveSync and other clients.
export function legacyAuthFindings(policies) {
  const blocks = p => allUsers(p) && allApps(p) && controls(p).includes('block') && ['exchangeActiveSync', 'other'].every(c => (p.conditions?.clientAppTypes || []).includes(c));
  const enforced = policies.filter(p => on(p) && blocks(p)), trial = policies.filter(p => reportOnly(p) && blocks(p));
  if (enforced.length) return { count: 0, items: [], note: `Blocked by ${enforced.map(p => p.displayName).join(', ')}.` };
  return { count: 1, items: [{ text: 'Legacy authentication is not blocked', detail: trial.length ? `"${trial[0].displayName}" blocks it in report-only mode. Check its report-only results, then turn it On.` : 'No enabled Conditional Access policy blocks Exchange ActiveSync and other legacy clients for all users and all apps.', link: ZT_LINKS.caPolicies }],
    note: 'Legacy protocols cannot do MFA, so they are how password spray gets past it.' };
}

// Tier 0 user accounts: direct holders, and members of groups that hold a Tier 0 role (with that group's roles).
export function tier0Users(raw) {
  const kind = o => String(o?.['@odata.type'] || '').replace('#microsoft.graph.', '');
  const out = new Map();
  for (const [id, h] of raw.holders) {
    if (h.tier !== 0) continue;
    if (kind(h.principal) === 'user') out.set(id, { id, name: h.principal.displayName || h.principal.userPrincipalName, roleIds: new Set(h.roleIds), groups: new Set() });
    if (kind(h.principal) === 'group') for (const m of raw.groupMembers.get(id) || []) {
      if (kind(m) && kind(m) !== 'user') continue;
      const u = out.get(m.id) || { id: m.id, name: m.displayName || m.userPrincipalName, roleIds: new Set(), groups: new Set() };
      for (const r of h.roleIds) u.roleIds.add(r);
      u.groups.add(id);
      out.set(m.id, u);
    }
  }
  return [...out.values()];
}

// 2. Tier 0 admins not covered by an enabled policy that requires a phishing-resistant authentication strength.
export function phishingFindings(policies, admins) {
  const strong = policies.filter(p => {
    const combos = p.grantControls?.authenticationStrength?.allowedCombinations || [];
    return on(p) && allApps(p) && combos.length && combos.every(c => PHISHING_RESISTANT.has(c));
  });
  const applies = (p, a) => {
    const u = users(p), ids = new Set([a.id]);
    const inc = (u.includeUsers || []).includes('All') || any(u.includeUsers, ids) || any(u.includeRoles, a.roleIds) || any(u.includeGroups, a.groups);
    const exc = any(u.excludeUsers, ids) || any(u.excludeRoles, a.roleIds) || any(u.excludeGroups, a.groups);
    return inc && !exc;
  };
  const items = admins.filter(a => !strong.some(p => applies(p, a))).sort((x, y) => String(x.name).localeCompare(String(y.name)))
    .map(a => ({ text: a.name, detail: strong.length ? 'Holds a Tier 0 role but no phishing-resistant policy applies to this account (excluded, or the policy does not target its role).' : 'Holds a Tier 0 role and no enabled policy requires a phishing-resistant authentication strength.', link: ZT_LINKS.user(a.id) }));
  return { count: items.length, items, note: `${admins.length} Tier 0 account(s) checked against ${strong.length} enabled phishing-resistant polic${strong.length === 1 ? 'y' : 'ies'}. Emergency access accounts show here when excluded; give them a passkey or certificate. Group exclusions are checked only for the groups that grant the role.` };
}

// 3. Standing privilege: permanent active (not PIM eligible) Tier 0 and Tier 1 assignments to users or groups.
export function standingFindings(raw, breakGlassIds = new Set()) {
  if (!raw.instances) throw Object.assign(new Error(raw.instancesError || 'PIM assignment schedules were not read'), { status: 403 });
  const defs = new Map(raw.defs.map(d => [d.id, d]));
  const items = [];
  for (const i of raw.instances) {
    if (i.assignmentType !== 'Assigned' || i.endDateTime || breakGlassIds.has(i.principalId)) continue;
    const kind = String(i.principal?.['@odata.type'] || '').replace('#microsoft.graph.', '');
    if (kind === 'servicePrincipal') continue; // apps cannot use PIM; the tier breach findings cover their owners
    const def = defs.get(i.roleDefinitionId);
    if (!def) continue;
    const t = classifyRole('entra', (def.rolePermissions || []).flatMap(p => p.allowedResourceActions || []), { scope: i.directoryScopeId || '/' }).tier;
    if (t !== 0 && t !== 1) continue;
    items.push({ t, text: i.principal?.displayName || i.principal?.userPrincipalName || i.principalId, detail: `Permanent active ${def.displayName} (Tier ${t})${kind === 'group' ? ' through a group assignment' : ''}. Make it PIM eligible with an end date.`, link: kind === 'user' ? ZT_LINKS.user(i.principalId) : ZT_LINKS.roles });
  }
  items.sort((a, b) => a.t - b.t || String(a.text).localeCompare(String(b.text)));
  return { count: items.length, items: items.map(({ t: _t, ...i }) => i), note: `Emergency access accounts are left out: Microsoft recommends a permanent Global Administrator role for them. Service principals cannot use PIM.` };
}

// 4. Conditional Access coverage: risk-based policies and a device signal.
export function caGapFindings(policies) {
  const enabled = policies.filter(on), items = [];
  const has = f => enabled.filter(f);
  const missing = (f, text, detail) => { if (!has(f).length) items.push({ text, detail: policies.some(p => reportOnly(p) && f(p)) ? `${detail} One exists in report-only mode; check its results, then turn it On.` : detail, link: ZT_LINKS.caPolicies }); };
  missing(p => (p.conditions?.signInRiskLevels || []).length > 0, 'No sign-in risk policy', 'No enabled policy uses the sign-in risk condition. Needs Entra ID P2.');
  missing(p => (p.conditions?.userRiskLevels || []).length > 0, 'No user risk policy', 'No enabled policy uses the user risk condition. Needs Entra ID P2.');
  missing(p => controls(p).some(c => c === 'compliantDevice' || c === 'domainJoinedDevice'), 'No device signal in Conditional Access', 'No enabled policy requires a compliant or Microsoft Entra hybrid joined device, so device health never decides access.');
  return { count: items.length, items, note: `${enabled.length} enabled polic${enabled.length === 1 ? 'y' : 'ies'} checked for sign-in risk, user risk and device conditions.` };
}
