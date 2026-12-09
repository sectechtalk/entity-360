// Elevation API: a small local API that ex360 (Exchange 360) and Entity 360 itself use to ask about PIM elevation.
//   GET /api/elevation/eligible?user=   what the user can activate (Entra roles, PIM groups, Azure roles)
//   GET /api/elevation/active?user=     what is active now, with minutes left, plus requests pending approval
//   GET /api/elevation/approvals        requests waiting on the signed-in person as approver
//   GET /api/elevation/powershell       the PowerShell for every elevation step
//   POST /api/elevation/activate        Entity 360's own pages only (CSRF); other apps open /elevate instead
// Every read uses the signed-in viewer's own delegated token from their Entity 360 browser session. Activation runs
// only as that person (their MFA, their reason): Entity 360 never elevates with its own app identity, and another
// app never submits an activation. It opens /elevate, where the person signs in and gives the reason.
// The API answers only on this PC: never in hosted mode, only on the localhost host names, and only to the origins in
// E360_ELEVATION_ORIGINS (default: ex360 at http://localhost:8360).
import { GUID, fail, queryUrl, describeError, odata } from './model.mjs';
import { pimTable, checkTarget, PIM_TYPES } from './pim.mjs';
import { psForRow, psEligible, psActive, psApprovals, psSteps, psConnect } from '../public/elevation-ps.js';

const DIR = '/v1.0/roleManagement/directory';
const GRP = '/v1.0/identityGovernance/privilegedAccess/group';
export const DEFAULT_CALLERS = ['http://localhost:8360', 'http://127.0.0.1:8360'];
const ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1):\d{2,5}$/;
const UPN = /^[^\s@'"<>]{1,113}@[A-Za-z0-9.-]{1,255}$/;

// Allowed calling origins. Only http://localhost or http://127.0.0.1 origins are ever accepted, whatever the setting says.
export function elevationOrigins(env = process.env) {
  const raw = env.E360_ELEVATION_ORIGINS === undefined ? DEFAULT_CALLERS : String(env.E360_ELEVATION_ORIGINS).split(',');
  return [...new Set(raw.map(s => s.trim().replace(/\/$/, '')).filter(s => ORIGIN.test(s)))];
}
export const elevationEnabled = ({ hosted = false, publicUrl = null, env = process.env } = {}) => !hosted && !publicUrl && env.E360_ELEVATION_API !== 'false';
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
export const isLoopback = addr => LOOPBACK.has(String(addr || ''));

// The person to look up: "me" (or empty, or the viewer's own UPN/id) reads with filterByCurrentUser; anyone else
// needs E360.Reader in Entity 360 and a directory role that Microsoft accepts for reading another user's PIM data.
export const isSelfRef = (viewer, raw) => { const v = String(raw ?? '').trim().toLowerCase(); return !v || v === 'me' || v === String(viewer.upn || '').toLowerCase() || v === String(viewer.id || '').toLowerCase(); };
export async function resolveUser(api, viewer, raw) {
  const v = String(raw ?? '').trim();
  if (isSelfRef(viewer, v)) return { id: viewer.id, upn: viewer.upn || null, name: viewer.name || viewer.upn || null, self: true };
  if (!GUID.test(v) && !UPN.test(v)) throw fail('user must be me, a user principal name or an object id.', 400);
  let u;
  try { u = await api.request(`/v1.0/users/${encodeURIComponent(v)}?$select=id,userPrincipalName,displayName`); }
  catch (e) { throw fail(e.status === 404 ? `No user ${v} in this tenant.` : `Could not look up ${v}: ${describeError(e)}.`, e.status === 404 ? 404 : e.status === 403 ? 403 : 502); }
  if (!u?.id || !GUID.test(u.id)) throw fail(`No user ${v} in this tenant.`, 404);
  if (u.id.toLowerCase() === String(viewer.id).toLowerCase()) return { id: viewer.id, upn: u.userPrincipalName, name: u.displayName, self: true };
  return { id: u.id, upn: u.userPrincipalName || null, name: u.displayName || null, self: false };
}

export const minutesLeft = (end, now = Date.now()) => { const t = Date.parse(end || ''); return Number.isFinite(t) ? Math.max(0, Math.round((t - now) / 60000)) : null; };
// The address of Entity 360's own activation page for one row: the caller opens it, the person signs in and gives the reason.
export function activateUrl(base, row) {
  const p = new URLSearchParams({ type: row.type, name: String(row.name || ''), target: JSON.stringify(row.target || {}) });
  return `${base}/elevate?${p}`;
}
const pick = (row, extra = {}) => ({ type: row.type, name: row.name, scope: row.scopeLabel || row.scope || null, state: row.state, memberType: row.memberType || null, start: row.start || null, end: row.end || null, key: row.key, target: row.target, ...extra });

// Requests by this user still waiting for an approver. Self: filterByCurrentUser(on='principal'); another user: principalId.
async function pendingFor(api, who, problems) {
  const out = [], status = "status eq 'PendingApproval'";
  const sources = [
    ['Entra role', `${DIR}/roleAssignmentScheduleRequests`, { '$expand': 'roleDefinition' }],
    ['Group', `${GRP}/assignmentScheduleRequests`, {}],
  ];
  for (const [type, base, extra] of sources) {
    const url = who.self ? queryUrl(`${base}/filterByCurrentUser(on='principal')`, { '$filter': status, ...extra }) : queryUrl(base, { '$filter': `principalId eq '${odata(who.id)}' and ${status}`, ...extra });
    try {
      for (const x of (await api.pages(url)).rows || []) {
        if (type === 'Entra role') out.push({ type, id: x.id, name: x.roleDefinition?.displayName || x.roleDefinitionId, scope: x.directoryScopeId || '/', state: 'Pending approval', requested: x.createdDateTime || null, reason: x.justification || null, approvalId: x.approvalId || null, target: { roleDefinitionId: x.roleDefinitionId, directoryScopeId: x.directoryScopeId || '/' } });
        else out.push({ type, id: x.id, name: x.groupId, scope: `Group ${x.accessId || 'member'}`, state: 'Pending approval', requested: x.createdDateTime || null, reason: x.justification || null, approvalId: x.approvalId || null, target: { groupId: x.groupId, accessId: x.accessId === 'owner' ? 'owner' : 'member' } });
      }
    } catch (e) { problems.push({ source: `${type} pending requests`, status: e.status || null, reason: describeError(e) }); }
  }
  await nameGroups(api, out);
  return out;
}
async function nameGroups(api, rows) {
  const names = new Map();
  for (const r of rows.filter(x => x.type === 'Group' && GUID.test(String(x.target?.groupId || '')))) {
    const id = r.target.groupId;
    if (!names.has(id)) { let n = id; try { n = (await api.request(`/v1.0/groups/${id}?$select=displayName`)).displayName || id; } catch { /* keep id */ } names.set(id, n); }
    r.name = names.get(id);
  }
}

export async function eligible(api, who, { base, tenantId, azure = false } = {}) {
  const t = await pimTable(api, { id: who.id, self: who.self }, { azure });
  const rows = t.rows.filter(r => r.state === 'Eligible' || r.eligible).map(r => pick(r, {
    activeNow: r.state !== 'Eligible', eligibleUntil: r.eligibleEnd ?? null,
    canActivate: who.self && r.action === 'activate',
    activateUrl: who.self && r.action === 'activate' ? activateUrl(base, r) : null,
    powershell: who.self ? psForRow(r, { tenantId }) : null,
  }));
  return { user: who, rows, problems: t.problems, notes: t.notes, powershell: { connect: psConnect({ tenantId }), list: psEligible({ userId: who.self ? null : who.id }) }, readAt: t.readAt };
}

export async function active(api, who, { tenantId, azure = false, now = Date.now() } = {}) {
  const t = await pimTable(api, { id: who.id, self: who.self }, { azure }), problems = [...t.problems];
  const rows = t.rows.filter(r => r.state !== 'Eligible').map(r => pick(r, {
    minutesLeft: minutesLeft(r.end, now), permanent: !r.end,
    canDeactivate: who.self && r.action === 'deactivate',
    powershell: who.self && r.action === 'deactivate' ? psForRow(r, { tenantId, action: 'deactivate' }) : null,
  }));
  const pending = await pendingFor(api, who, problems);
  return { user: who, rows, pending, problems, notes: t.notes, powershell: { connect: psConnect({ tenantId }), list: psActive({ userId: who.self ? null : who.id }) }, readAt: t.readAt };
}

// Requests waiting on the signed-in person to approve. Microsoft only answers this for the caller (on='approver').
export async function approvals(api, { tenantId } = {}) {
  const rows = [], problems = [], status = "status eq 'PendingApproval'";
  const sources = [
    ['Entra role', `${DIR}/roleAssignmentScheduleRequests/filterByCurrentUser(on='approver')`, { '$filter': status, '$expand': 'roleDefinition,principal' }],
    ['Group', `${GRP}/assignmentScheduleRequests/filterByCurrentUser(on='approver')`, { '$filter': status, '$expand': 'principal' }],
  ];
  for (const [type, base, params] of sources) {
    let r;
    try { r = await api.pages(queryUrl(base, params)); }
    catch (e) {
      // Some tenants reject $expand=principal on this function: read again without it.
      if (e.status === 400) { try { const { $expand, ...rest } = params; r = await api.pages(queryUrl(base, type === 'Entra role' ? { ...rest, '$expand': 'roleDefinition' } : rest)); } catch (e2) { problems.push({ source: `${type} approvals`, status: e2.status || null, reason: describeError(e2) }); continue; } }
      else { problems.push({ source: `${type} approvals`, status: e.status || null, reason: describeError(e) }); continue; }
    }
    for (const x of r.rows || []) rows.push({
      type, id: x.id, approvalId: x.approvalId || null,
      name: type === 'Entra role' ? x.roleDefinition?.displayName || x.roleDefinitionId : x.groupId,
      scope: type === 'Entra role' ? x.directoryScopeId || '/' : `Group ${x.accessId || 'member'}`,
      requester: x.principal?.userPrincipalName || x.principal?.displayName || x.principalId || null,
      requesterId: x.principalId || null, reason: x.justification || null, requested: x.createdDateTime || null,
      target: type === 'Entra role' ? { roleDefinitionId: x.roleDefinitionId, directoryScopeId: x.directoryScopeId || '/' } : { groupId: x.groupId, accessId: x.accessId === 'owner' ? 'owner' : 'member' },
    });
  }
  await nameGroups(api, rows);
  return { rows, problems, approveIn: 'https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/ApproveRequestMenuBlade/~/aadmigratedroles', powershell: { connect: psConnect({ tenantId }), list: psApprovals() }, readAt: new Date().toISOString() };
}

export const powershell = ({ tenantId } = {}) => ({ steps: psSteps({ tenantId }), note: 'Run in PowerShell 7 on this PC, signed in as yourself. Microsoft applies the same PIM policy (approval, MFA, reason, ticket) as in the portal.' });

// The query string that /elevate carries: the row to activate. Validated with the same rules as My PIM.
export function elevateRequest(q = {}) {
  const type = String(q.type || '');
  if (!PIM_TYPES.includes(type)) throw fail('Invalid type.', 400);
  let raw;
  try { raw = typeof q.target === 'string' ? JSON.parse(q.target) : q.target; } catch { throw fail('Invalid target.', 400); }
  return { type, name: String(q.name || '').slice(0, 256), target: checkTarget(type, raw || {}) };
}
