// TENANT > Exchange role groups and Exchange role group members. Read-only, live, with the viewer's own sign-in.
//   Role groups and their roles: Microsoft Graph beta /roleManagement/exchange (RoleManagement.Read.All). Graph has no
//   member data for Exchange role groups, so if Graph is not consented the list comes from Exchange PowerShell instead.
//   Members: Exchange Online PowerShell only (Get-RoleGroupMember), run on the Entity 360 host by
//   server/exo/Get-E360ExchangeRoleGroups.ps1 with the viewer's delegated Exchange token (Exchange.Manage).
// Nothing is stored and nothing is changed: Get-RoleGroup, Get-RoleGroupMember and Graph GETs only.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describeError } from '../model.mjs';
import { exoConfig, runExoScript, errorDetail, EXO_TIMEOUT_MS } from '../exchange-access.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const ROLE_GROUP_SCRIPT = path.join(root, 'server', 'exo', 'Get-E360ExchangeRoleGroups.ps1');
export const EXO_ROLE_SCOPE = 'RoleManagement.Read.All';
export const EAC_ROLE_GROUPS = 'https://admin.cloud.microsoft/exchange#/adminRoles';
const LEARN_PERMISSIONS = 'https://learn.microsoft.com/exchange/permissions-exo/permissions-exo';
const LEARN_MEMBERS = 'https://learn.microsoft.com/powershell/module/exchangepowershell/get-rolegroupmember';

// Exchange marks built-in and custom role groups the same way (RoleGroupType Standard on every group), and Graph returns
// only names, so Built-in is decided by name: the role groups Microsoft creates in every Exchange Online organization,
// including the Microsoft Purview groups (Communication Compliance, Information Protection, Insider Risk Management,
// Privacy Management...). The list was checked against Get-RoleGroup in contoso.com on 2026-12-07: all 27 groups
// created when the tenant was provisioned are here. Groups whose Capabilities include Partner_Managed (TenantAdmins_...,
// GlobalReaders_..., SecurityAdmins_..., RIM-MailboxAdmins...) are Microsoft-managed links to Entra roles; Graph lists
// no roles for them, so they are also matched by name pattern.
export const BUILT_IN_ROLE_GROUPS = new Set([
  // Exchange Online
  'Organization Management', 'View-Only Organization Management', 'Recipient Management', 'Help Desk', 'Hygiene Management',
  'Discovery Management', 'Compliance Management', 'Records Management', 'Security Administrator', 'Security Operator',
  'Security Reader', 'Server Management', 'UM Management', 'Public Folder Management', 'ExchangeServiceAdmins',
  'Places Administrator',
  // Microsoft Purview, created in Exchange Online by Microsoft
  'Compliance Administrator', 'Communication Compliance', 'Communication Compliance Administrators',
  'Communication Compliance Analysts', 'Communication Compliance Investigators', 'Communication Compliance Viewers',
  'Information Protection', 'Information Protection Admins', 'Information Protection Analysts',
  'Information Protection Investigators', 'Information Protection Readers',
  'Insider Risk Management', 'Insider Risk Management Admins', 'Insider Risk Management Analysts',
  'Insider Risk Management Approvers', 'Insider Risk Management Auditors', 'Insider Risk Management Investigators',
  'Insider Risk Management Session Approvers',
  'Privacy Management', 'Privacy Management Administrators', 'Privacy Management Analysts',
  'Privacy Management Contributors', 'Privacy Management Investigators', 'Privacy Management Viewers',
].map(n => n.toLowerCase()));
export const MICROSOFT_MANAGED = 'Microsoft managed (Entra role)';
const PARTNER_NAME = /^(?:(?:tenantadmins|globalreaders|securityadmins|securityreaders|helpdeskadmins|complianceadmins|exchangeadmins)_\d+|rim-mailboxadmins[0-9a-f]{32})$/;
export function groupType(name, capabilities = []) {
  const n = String(name || '').trim().toLowerCase();
  if ((capabilities || []).some(c => /partner_managed/i.test(c)) || PARTNER_NAME.test(n)) return MICROSOFT_MANAGED;
  if (BUILT_IN_ROLE_GROUPS.has(n) || /^exchangeserviceadmins_/.test(n)) return 'Built-in';
  return 'Custom';
}

const text = (v, max = 400) => (typeof v === 'string' ? v.slice(0, max) : v == null ? '' : String(v).slice(0, max));
const list = (v, n = 1000) => (Array.isArray(v) ? v : v == null ? [] : [v]).slice(0, n);
const STATUSES = new Set(['live', 'denied', 'error', 'noModule']);

// Bounds and shapes the script output. Anything unexpected becomes an error result, never a thrown exception.
export function parseRoleGroups(stdout) {
  let r;
  try { r = JSON.parse(String(stdout).replace(/^﻿/, '').trim()); } catch { return { status: 'error', message: 'The Exchange role group read returned output Entity 360 could not read.', groups: [] }; }
  if (r?.status !== 'live') return { status: STATUSES.has(r?.status) ? r.status : 'error', message: text(r?.message, 600), groups: [] };
  return {
    status: 'live', message: '', notes: list(r.notes, 20).map(n => text(n)),
    groups: list(r.groups, 2000).map(g => ({
      name: text(g?.name, 256), description: text(g?.description, 600),
      roles: list(g?.roles, 200).map(x => text(x, 200)).filter(Boolean),
      capabilities: list(g?.capabilities, 20).map(x => text(x, 80)),
      membersRead: g?.membersRead === true, membersError: text(g?.membersError, 400),
      members: list(g?.members, 5000).map(m => ({ name: text(m?.name, 256), type: text(m?.type, 80) || text(m?.fallbackType, 80), address: text(m?.address, 320), id: text(m?.id, 64) })),
    })).filter(g => g.name),
  };
}

// Runs the PowerShell read with the viewer's Exchange token. Returns { status, message, groups }.
export async function readRoleGroups(exo, { members }) {
  const config = exo?.config || exoConfig();
  if (config.cloud) return { status: 'off', message: 'Entity 360 is hosted in the cloud. Exchange role group members are read by PowerShell on the Entity 360 host, so only a copy running on your own Windows PC can show them.', groups: [] };
  if (!config.enabled) return { status: 'off', message: config.platform !== 'win32' ? 'Exchange role group members need Entity 360 running on Windows (PowerShell reads them).' : 'Exchange reads are turned off (E360_EXO_ENABLED=false).', groups: [] };
  if (!exo?.getToken) return { status: 'notConnected', message: 'No Exchange Online sign-in for this session.', groups: [] };
  let exchangeToken;
  try { exchangeToken = await exo.getToken('exchange'); }
  catch (e) { return { status: 'notConnected', message: `No Exchange Online token for your sign-in (${describeError(e)}). Run Grant-E360ExchangeScopes.ps1 -ExchangeOnly -Apply on the Entity 360 host, then sign out of Entity 360 and back in.`, groups: [] }; }
  try { return parseRoleGroups(await (exo.run || runExoScript)({ exchangeToken, viewerUpn: exo.viewerUpn || '', members: Boolean(members) }, { script: ROLE_GROUP_SCRIPT })); }
  catch (e) {
    const why = e?.killed ? `The Exchange read timed out after ${EXO_TIMEOUT_MS / 1000} seconds.` : `The Exchange read did not complete on this host${errorDetail(e) ? `: ${errorDetail(e)}` : '.'}`;
    console.error(`[exchange-rolegroups] ${why}`);
    return { status: 'error', message: why, groups: [] };
  }
}

// Graph: one row per role group, built from role assignments whose principal is "/RoleGroups/<name>".
export async function graphRoleGroups(api) {
  const defs = (await api.pages('/beta/roleManagement/exchange/roleDefinitions?$select=id,displayName')).rows || [];
  const names = new Map(defs.map(d => [d.id, d.displayName || d.id]));
  const assignments = (await api.pages('/beta/roleManagement/exchange/roleAssignments')).rows || [];
  const groups = new Map();
  for (const a of assignments) {
    const m = /^\/RoleGroups\/(.+)$/i.exec(String(a.principalId || ''));
    if (!m) continue;
    const name = m[1];
    if (!groups.has(name)) groups.set(name, new Set());
    groups.get(name).add(names.get(a.roleDefinitionId) || a.roleDefinitionId);
  }
  return [...groups].map(([name, roles]) => ({ name, roles: [...roles].filter(Boolean).sort(), capabilities: [], description: '' }));
}

const sortGroups = groups => [...groups].sort((a, b) => a.name.localeCompare(b.name));
const typeCell = t => ({ text: t, badge: true, tone: t === 'Custom' ? 'warn' : 'info' });
const countType = (rows, t) => rows.filter(r => r[1].text === t).length;
const rolesText = roles => roles.length ? roles.join(', ') : 'None';

export const PS_ROLE_GROUPS = `# Read-only. Exchange Online PowerShell (ExchangeOnlineManagement 3.8.0 or later).
Connect-ExchangeOnline -UserPrincipalName admin@contoso.com
Get-RoleGroup -ResultSize Unlimited |
  Select-Object Name, Description, @{ n = 'Roles'; e = { ($_.Roles | ForEach-Object { "$_" -replace '^.*\\\\', '' }) -join ', ' } } |
  Sort-Object Name | Format-Table -Wrap

# The same list from Microsoft Graph (beta), as this page reads it. Needs ${EXO_ROLE_SCOPE}.
Connect-MgGraph -Scopes ${EXO_ROLE_SCOPE}
$defs = @{}; (Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/beta/roleManagement/exchange/roleDefinitions?$select=id,displayName').value | ForEach-Object { $defs[$_.id] = $_.displayName }
$uri = 'https://graph.microsoft.com/beta/roleManagement/exchange/roleAssignments'; $rows = @()
while ($uri) { $page = Invoke-MgGraphRequest -Uri $uri; $rows += $page.value; $uri = $page.'@odata.nextLink' }
$rows | Where-Object principalId -like '/RoleGroups/*' | Group-Object principalId |
  Select-Object @{ n = 'RoleGroup'; e = { $_.Name -replace '^/RoleGroups/', '' } }, @{ n = 'Roles'; e = { ($_.Group | ForEach-Object { $defs[$_.roleDefinitionId] }) -join ', ' } }`;

export const PS_MEMBERS = `# Read-only. Exchange Online PowerShell (ExchangeOnlineManagement 3.8.0 or later). Graph has no member data for Exchange role groups.
Connect-ExchangeOnline -UserPrincipalName admin@contoso.com
Get-RoleGroup -ResultSize Unlimited | ForEach-Object {
  $g = $_
  Get-RoleGroupMember -Identity $g.Identity -ResultSize Unlimited |
    Select-Object @{ n = 'RoleGroup'; e = { $g.Name } }, DisplayName, RecipientTypeDetails, PrimarySmtpAddress
} | Sort-Object RoleGroup, DisplayName | Format-Table -AutoSize

# One role group:
Get-RoleGroupMember -Identity 'Organization Management' -ResultSize Unlimited`;

const psGuide = (title, code, why, learn) => ({ title: 'PowerShell for this page', guides: [{ title, why, code, codeNote: 'PowerShell (read-only: Get- cmdlets and Graph GETs only):', learn }], collapsed: true });

async function roleGroupsPage(api, { notes, exchange }) {
  let groups = null, source = '';
  try { groups = await graphRoleGroups(api); source = `Microsoft Graph beta /roleManagement/exchange (${EXO_ROLE_SCOPE}).`; }
  catch (e) {
    const denied = [401, 403].includes(e?.status);
    notes.push(`Microsoft Graph: ${denied ? `not readable with your sign-in. Entity 360 needs the delegated permission ${EXO_ROLE_SCOPE} (Grant-E360RoleScopes.ps1 -Apply), then sign out and back in.` : describeError(e)}`);
  }
  if (!groups) {
    const ps = await readRoleGroups(exchange, { members: false });
    if (ps.status === 'live') { groups = ps.groups; source = 'Exchange Online PowerShell (Get-RoleGroup), because Microsoft Graph could not be read.'; }
    else notes.push(`Exchange Online PowerShell: ${ps.message}`);
  }
  const rows = sortGroups(groups || []).map(g => {
    const t = groupType(g.name, g.capabilities);
    return [{ text: g.name, link: EAC_ROLE_GROUPS }, typeCell(t), g.roles.length, { text: rolesText(g.roles), values: g.roles.length ? g.roles : ['None'] }];
  });
  return [
    groups && { title: 'Role groups', note: `${rows.length} role groups: ${countType(rows, 'Built-in')} built-in, ${countType(rows, 'Custom')} custom${countType(rows, MICROSOFT_MANAGED) ? `, ${countType(rows, MICROSOFT_MANAGED)} Microsoft managed` : ''}. Source: ${source} Built-in is decided by name: Exchange marks built-in and custom role groups the same way. Members are on the Exchange role group members page.`, columns: ['Role group', 'Type', 'Roles', 'Role names'], rows, filters: true, link: EAC_ROLE_GROUPS, linkLabel: 'Open in Exchange admin center' },
    psGuide('List role groups and their roles', PS_ROLE_GROUPS, 'Run this in PowerShell to get the same list this page shows. It changes nothing.', LEARN_PERMISSIONS),
  ];
}

async function membersPage(_api, { notes, exchange }) {
  const ps = await readRoleGroups(exchange, { members: true });
  if (ps.status !== 'live') notes.push(`Exchange Online PowerShell: ${ps.message}`);
  const rows = [];
  let empty = 0;
  for (const g of sortGroups(ps.groups)) {
    const t = typeCell(groupType(g.name, g.capabilities));
    if (!g.membersRead) { rows.push([{ text: g.name, link: EAC_ROLE_GROUPS }, t, { text: 'Not read', badge: true, tone: 'unknown' }, g.membersError || 'Get-RoleGroupMember failed', '']); continue; }
    if (!g.members.length) { empty++; rows.push([{ text: g.name, link: EAC_ROLE_GROUPS }, t, { text: 'No members', badge: true, tone: 'info' }, '', '']); continue; }
    for (const m of [...g.members].sort((a, b) => a.name.localeCompare(b.name))) rows.push([{ text: g.name, link: EAC_ROLE_GROUPS }, t, m.name, m.type, m.address]);
  }
  const people = rows.length - empty - ps.groups.filter(g => !g.membersRead).length;
  return [
    ps.status === 'live' && { title: 'Role group members', note: `${ps.groups.length} role groups, ${people} memberships, ${empty} groups with no members. Direct members as Exchange returns them; a group listed as a member is not expanded. Read live by Get-RoleGroupMember with your own sign-in.`, columns: ['Role group', 'Type', 'Member', 'Member type', 'Email or sign-in name'], rows, link: EAC_ROLE_GROUPS },
    psGuide('List every role group member', PS_MEMBERS, 'Run this in PowerShell to get the same list this page shows. It changes nothing.', LEARN_MEMBERS),
  ];
}

export const EXCHANGE_PAGES = {
  't-exo-rolegroups': { section: 'TENANT', title: 'Exchange role groups', load: roleGroupsPage },
  't-exo-members': { section: 'TENANT', title: 'Exchange role group members', load: membersPage },
};
