// Enterprise Access Model tier of a role, from the actions its definition allows.
// The classification is EntraOps' (MIT, Cloud-Architekt/EntraOps, Classification/Templates), bundled in
// server/tiers/entraops-classification.json with its license next to it. Nothing is fetched at run time.
//   Tier 0  Control plane     can take over identity, security or the tenant itself
//   Tier 1  Management plane  manages workloads, devices or data, but not the control plane
//   Tier 2  User access       reads or uses what a normal user can
// A role takes the most privileged tier any of its actions reaches. Pure functions: role in, tier out.
import { readFileSync } from 'node:fs';

const DATA = JSON.parse(readFileSync(new URL('./tiers/entraops-classification.json', import.meta.url), 'utf8'));
export const TIER_SOURCE = { name: 'EntraOps classification (MIT)', url: 'https://github.com/Cloud-Architekt/EntraOps', fetched: DATA.fetched };
export const TIER_NAMES = { 0: 'Control plane', 1: 'Management plane', 2: 'User access' };
export const tierLabel = t => t == null ? 'Unclassified' : `Tier ${t}: ${TIER_NAMES[t]}`;

// Intune's Graph actions use underscores (Microsoft.Intune_Roles_Assign); EntraOps writes Microsoft.Intune/Roles/Assign.
const norm = a => { const x = String(a || '').trim().toLowerCase(); return x.startsWith('microsoft.intune_') ? x.replace(/_/g, '/') : x; };
const globCache = new Map();
const glob = p => {
  if (!globCache.has(p)) globCache.set(p, new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`));
  return globCache.get(p);
};
// EntraOps lists action strings as role definitions write them ('*/read' is Reader's own action), so a role action
// matches when it is the same string or a classification pattern covers it ('Microsoft.KeyVault/vaults/*'). The one
// exception is a bare '*' (Owner, Contributor): it allows every action, so it reaches every classified action
// that its notActions do not take away. Any other wildcard role action ('*/read') must match a classified string exactly.
const covers = (roleAction, classAction) => roleAction === '*' || roleAction === classAction || (!roleAction.includes('*') && glob(classAction).test(roleAction));

// EntraOps scope '/' means tenant-wide only; '/*' means any scope; '/AccessPackageCatalog/*' a catalog.
function scopeMatches(scopes, scope) {
  const s = String(scope || '/');
  return (scopes || ['/']).some(p => p === '/*' || p === s || (p.endsWith('/*') && s.startsWith(p.slice(0, -1))));
}

const COMPILED = Object.fromEntries(Object.entries(DATA.systems).map(([sys, defs]) =>
  [sys, defs.map(d => ({ ...d, actions: d.actions.map(norm) })).sort((x, y) => x.tier - y.tier)]));

// system: entra | intune | defender | governance | azure
// actions: allowed actions; notActions: Azure exclusions (Contributor's Microsoft.Authorization/*/Write)
export function classifyRole(system, actions, { scope = '/', notActions = [] } = {}) {
  const defs = COMPILED[system];
  if (!defs || !Array.isArray(actions)) return { tier: null, label: tierLabel(null), services: [], reason: defs ? 'Role actions were not returned' : `No classification for ${system}` };
  const have = [...new Set(actions.map(norm).filter(Boolean))], not = notActions.map(norm).filter(Boolean);
  let tier = null; const services = new Set(), matched = new Set();
  for (const d of defs) {
    if (tier != null && d.tier > tier) break;
    if (!scopeMatches(d.scopes, scope)) continue;
    for (const ca of d.actions) {
      if (not.some(n => glob(n).test(ca))) continue;
      const hit = have.find(a => covers(a, ca));
      if (hit) { tier = d.tier; services.add(d.service); matched.add(hit); }
    }
  }
  return { tier, label: tierLabel(tier), services: [...services], matched: [...matched].slice(0, 20),
    reason: tier == null ? (have.length ? 'No action of this role is in the EntraOps classification' : 'The role definition lists no actions') : `${[...services].join(', ')}` };
}

// Azure role definitions come back from Resource Graph as the JSON text of properties.permissions.
export function azureActions(permissionsText) {
  let perms = [];
  try { perms = JSON.parse(permissionsText || '[]'); } catch { return null; }
  if (!Array.isArray(perms) || !perms.length) return null;
  return {
    actions: perms.flatMap(p => [...(p.actions || []), ...(p.dataActions || [])]),
    notActions: perms.flatMap(p => [...(p.notActions || []), ...(p.notDataActions || [])]),
  };
}

// Adds tier fields to a role row the Access page and PDF already build.
export function tierRow(row) {
  const system = { roles: 'entra', intuneRoles: 'intune', defenderRoles: 'defender', azure: 'azure' }[row.source];
  if (!system) return row;
  let c;
  if (system === 'azure') {
    const a = azureActions(row.evidence?.roleActions);
    c = a ? classifyRole('azure', a.actions, { scope: '/*', notActions: a.notActions }) : classifyRole('azure', null);
  } else {
    const scope = system === 'entra' ? (row.evidence?.directoryScopeId || '/') : '/';
    c = classifyRole(system, row.permissions, { scope });
  }
  row.tier = c.tier; row.tierLabel = c.label; row.tierWhy = c.reason;
  return row;
}
