// PowerShell for every elevation step, so each one can be run by hand. Used by My PIM (activate form), the /elevate
// page that ex360 opens, the Elevation API responses and /elevation-api.html. Browser and Node both import this file.
// Cmdlet names come from the Microsoft Graph PowerShell and Az.Resources references on Microsoft Learn (checked
// 2026-12-02). Everything runs as the person signed in to PowerShell (delegated), never as Entity 360's app identity.

export const PS_SCOPES = {
  'Entra role': ['RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.ReadWrite.Directory'],
  Group: ['PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup'],
};
export const PS_MODULES = { graph: 'Microsoft.Graph.Identity.Governance', azure: 'Az.Resources' };
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// PowerShell single-quoted string: the only escape is '' for '. Line breaks become spaces.
export const psq = v => `'${String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/['‘’]/g, "''")}'`;
const guidOr = (v, placeholder) => (GUID.test(String(v || '')) ? String(v) : placeholder);
export const psDuration = minutes => { const n = Math.max(5, Math.floor(Number(minutes) || 60)), h = Math.floor(n / 60), m = n % 60; return `PT${h ? `${h}H` : ''}${m ? `${m}M` : ''}`; };

// Step 1: one connection per PowerShell window, as yourself. Graph covers Entra roles and PIM groups; Az covers Azure roles.
export function psConnect({ tenantId, types = ['Entra role', 'Group'] } = {}) {
  const tenant = guidOr(tenantId, '<tenant-id>'), lines = ['# Step 1. Connect as yourself. Your sign-in, your MFA. Run once per PowerShell 7 window.'];
  const graphTypes = types.filter(t => PS_SCOPES[t]);
  if (graphTypes.length) {
    const scopes = [...new Set(graphTypes.flatMap(t => PS_SCOPES[t]))].map(psq).join(',');
    lines.push(`# First time only: Install-Module ${PS_MODULES.graph} -Scope CurrentUser`,
      `Connect-MgGraph -TenantId ${psq(tenant)} -Scopes ${scopes} -NoWelcome`,
      "$meId = (Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id').id");
  }
  if (types.includes('Azure role')) lines.push(`# First time only: Install-Module ${PS_MODULES.azure} -Scope CurrentUser`, `Connect-AzAccount -Tenant ${psq(tenant)}`, ...(graphTypes.length ? [] : ['$meId = (Get-AzADUser -SignedIn).Id']));
  return lines.join('\n');
}

// Step 2 and 3: what you (or another user) are eligible for, and what is active now with the time left.
export function psEligible({ userId = null } = {}) {
  if (userId) {
    const id = guidOr(userId, '<user-object-id>');
    return ['# Step 2. Eligible roles and PIM groups for another user (needs Global Reader or Privileged Role Administrator).',
      `Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance -Filter "principalId eq '${id}'" -ExpandProperty roleDefinition |`,
      "  Select-Object @{n='Role';e={$_.RoleDefinition.DisplayName}}, RoleDefinitionId, DirectoryScopeId, EndDateTime",
      '# PIM groups: Microsoft refuses a principalId filter for another user, so ask group by group.',
      `Get-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleInstance -Filter "groupId eq '<group-id>'" | Where-Object PrincipalId -eq '${id}' |`,
      '  Select-Object GroupId, AccessId, EndDateTime'].join('\n');
  }
  return ['# Step 2. What you are eligible for.',
    "Invoke-MgFilterRoleManagementDirectoryRoleEligibilityScheduleInstanceByCurrentUser -On 'principal' -ExpandProperty roleDefinition |",
    "  Select-Object @{n='Role';e={$_.RoleDefinition.DisplayName}}, RoleDefinitionId, DirectoryScopeId, EndDateTime",
    "Invoke-MgFilterIdentityGovernancePrivilegedAccessGroupEligibilityScheduleInstanceByCurrentUser -On 'principal' |",
    "  Select-Object GroupId, @{n='Group';e={(Invoke-MgGraphRequest -Method GET -Uri \"https://graph.microsoft.com/v1.0/groups/$($_.GroupId)?`$select=displayName\").displayName}}, AccessId, EndDateTime"].join('\n');
}
const MINUTES_LEFT = "@{n='MinutesLeft';e={ if ($_.EndDateTime) { [int]([datetime]$_.EndDateTime).ToUniversalTime().Subtract([datetime]::UtcNow).TotalMinutes } else { 'Permanent' } }}";
export function psActive({ userId = null } = {}) {
  if (userId) {
    const id = guidOr(userId, '<user-object-id>');
    return ['# Step 3. Active roles for another user, with the minutes left.',
      `Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -Filter "principalId eq '${id}'" -ExpandProperty roleDefinition |`,
      `  Select-Object @{n='Role';e={$_.RoleDefinition.DisplayName}}, AssignmentType, DirectoryScopeId, EndDateTime, ${MINUTES_LEFT}`,
      '# Pending requests for that user:',
      `Get-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -Filter "principalId eq '${id}' and status eq 'PendingApproval'"`].join('\n');
  }
  return ['# Step 3. What is active for you now, with the minutes left, and what is waiting for approval.',
    "Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleInstanceByCurrentUser -On 'principal' -ExpandProperty roleDefinition |",
    `  Select-Object @{n='Role';e={$_.RoleDefinition.DisplayName}}, AssignmentType, DirectoryScopeId, EndDateTime, ${MINUTES_LEFT}`,
    "Invoke-MgFilterIdentityGovernancePrivilegedAccessGroupAssignmentScheduleInstanceByCurrentUser -On 'principal' |",
    `  Select-Object GroupId, AccessId, AssignmentType, EndDateTime, ${MINUTES_LEFT}`,
    "Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleRequestByCurrentUser -On 'principal' -Filter \"status eq 'PendingApproval'\" | Select-Object Id, RoleDefinitionId, Status, CreatedDateTime",
    "Invoke-MgFilterIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestByCurrentUser -On 'principal' -Filter \"status eq 'PendingApproval'\" | Select-Object Id, GroupId, AccessId, Status, CreatedDateTime"].join('\n');
}

// Step 4 and 5: activate and deactivate one row. row = { type, name, target } as e360's PIM table returns it.
export function psRequest(row, { action = 'activate', minutes = 60, reason = '', ticket = null } = {}) {
  const t = row?.target || {}, on = action === 'activate', name = String(row?.name || '').replace(/[\r\n]+/g, ' ');
  const why = psq(reason || '<your reason>'), dur = psDuration(minutes);
  const head = on ? `# Step 4. Activate ${name} for ${dur.slice(2).toLowerCase()} (Microsoft applies the PIM policy: approval, MFA, ticket).` : `# Step 5. Deactivate ${name} (allowed after 5 minutes of active time).`;
  const ticketLines = on && ticket?.number ? [`  ticketInfo       = @{ ticketNumber = ${psq(ticket.number)}; ticketSystem = ${psq(ticket.system || 'Entity 360')} }`] : [];
  const schedule = on ? ['  justification    = ' + why, `  scheduleInfo     = @{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = '${dur}' } }`, ...ticketLines] : [];
  if (row?.type === 'Group') {
    return [head, '$params = @{', `  action           = '${on ? 'selfActivate' : 'selfDeactivate'}'`, '  principalId      = $meId',
      `  groupId          = '${guidOr(t.groupId, '<group-id>')}'`, `  accessId         = '${t.accessId === 'owner' ? 'owner' : 'member'}'`, ...schedule, '}',
      '$r = New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest -BodyParameter $params',
      '$r | Select-Object Id, Status, Action, GroupId, AccessId',
      "# Status 'Provisioned' = done. 'PendingApproval' = waiting for an approver. Run Step 3 to see the time left."].join('\n');
  }
  if (row?.type === 'Azure role') {
    const scope = String(t.scope || '<scope>'), role = String(t.roleDefinitionId || '<role-definition-id>');
    return [head, `$scope = ${psq(scope)}`,
      `New-AzRoleAssignmentScheduleRequest -Name (New-Guid).Guid -Scope $scope -PrincipalId $meId -RoleDefinitionId ${psq(role)} -RequestType ${on ? 'SelfActivate' : 'SelfDeactivate'}${on ? ` -ScheduleInfoStartDateTime (Get-Date -Format o) -ExpirationType AfterDuration -ExpirationDuration ${dur} -Justification ${why}${t.eligibilityScheduleId ? ` -LinkedRoleEligibilityScheduleId ${psq(t.eligibilityScheduleId)}` : ''}` : ''} |`,
      '  Select-Object Name, Status, RequestType',
      "# Check: Get-AzRoleAssignmentScheduleInstance -Scope $scope -Filter 'asTarget()'"].join('\n');
  }
  return [head, '$params = @{', `  action           = '${on ? 'selfActivate' : 'selfDeactivate'}'`, '  principalId      = $meId',
    `  roleDefinitionId = '${guidOr(t.roleDefinitionId, '<role-definition-id>')}'`, `  directoryScopeId = ${psq(t.directoryScopeId || '/')}`, ...schedule, '}',
    '$r = New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter $params',
    '$r | Select-Object Id, Status, Action, RoleDefinitionId, DirectoryScopeId',
    "# Status 'Provisioned' = done. 'PendingApproval' = waiting for an approver. Run Step 3 to see the time left."].join('\n');
}

// Step 6: requests waiting on YOU as approver, and how to approve one. The approval calls use Invoke-MgGraphRequest
// because PIM approvals for directory roles exist only in Graph beta. Not yet run live in contoso.com.
export function psApprovals() {
  return ['# Step 6. Requests waiting on you to approve.',
    "Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleRequestByCurrentUser -On 'approver' -Filter \"status eq 'PendingApproval'\" -ExpandProperty roleDefinition,principal |",
    "  Select-Object Id, ApprovalId, @{n='Role';e={$_.RoleDefinition.DisplayName}}, PrincipalId, Justification, CreatedDateTime",
    "Invoke-MgFilterIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestByCurrentUser -On 'approver' -Filter \"status eq 'PendingApproval'\" |",
    '  Select-Object Id, ApprovalId, GroupId, AccessId, PrincipalId, Justification, CreatedDateTime',
    '# Approve a PIM group request (Graph v1.0). Put the ApprovalId from above in $approvalId. Not yet run live.',
    "$base = \"https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentApprovals/$approvalId\"",
    "$step = (Invoke-MgGraphRequest -Method GET -Uri \"$base/steps\").value | Where-Object status -eq 'InProgress' | Select-Object -First 1",
    "Invoke-MgGraphRequest -Method PATCH -Uri \"$base/steps/$($step.id)\" -Body @{ reviewResult = 'Approve'; justification = '<why you approve>' }",
    '# Approve an Entra role request (Graph beta). Not yet run live.',
    "$base = \"https://graph.microsoft.com/beta/roleManagement/directory/roleAssignmentApprovals/$approvalId\"",
    "$step = (Invoke-MgGraphRequest -Method GET -Uri \"$base/steps\").value | Where-Object status -eq 'InProgress' | Select-Object -First 1",
    "Invoke-MgGraphRequest -Method PATCH -Uri \"$base/steps/$($step.id)\" -Body @{ reviewResult = 'Approve'; justification = '<why you approve>' }"].join('\n');
}

// Everything for one row: connect, then activate (or deactivate), then check.
export function psForRow(row, { tenantId, action = 'activate', minutes = 60, reason = '', ticket = null } = {}) {
  return [psConnect({ tenantId, types: [row?.type || 'Entra role'] }), psRequest(row, { action, minutes, reason, ticket }), row?.type === 'Azure role' ? '' : psActive()].filter(Boolean).join('\n\n');
}
// The whole walkthrough, in order, for /elevation-api.html and GET /api/elevation/powershell.
export function psSteps({ tenantId } = {}) {
  const sample = { type: 'Group', name: '<PIM group>', target: { groupId: '<group-id>', accessId: 'member' } };
  const role = { type: 'Entra role', name: '<Entra role>', target: { roleDefinitionId: '<role-definition-id>', directoryScopeId: '/' } };
  return [
    { step: 1, title: 'Connect as yourself', script: psConnect({ tenantId }) },
    { step: 2, title: 'List what you are eligible for', script: psEligible() },
    { step: 3, title: 'List what is active, with time left, and what is pending', script: psActive() },
    { step: 4, title: 'Activate a PIM group', script: psRequest(sample, { action: 'activate', reason: '<your reason>' }) },
    { step: 4, title: 'Activate an Entra role', script: psRequest(role, { action: 'activate', reason: '<your reason>' }) },
    { step: 5, title: 'Deactivate early', script: psRequest(sample, { action: 'deactivate' }) },
    { step: 6, title: 'Approve requests waiting on you', script: psApprovals() },
  ];
}
