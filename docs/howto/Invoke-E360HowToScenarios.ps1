<#
.SYNOPSIS
  Runs every PowerShell example on the Entity 360 "Identity how-to" page against the tenant, with test objects only,
  reads each one back, and then deletes them.

.DESCRIPTION
  Every object this script makes is named e360-howto-test-*. Nothing else in the tenant is changed.
    Scenario 1  Role-assignable (PIM) security group, eligible member, PIM activation rules, Entra role on the group,
                self-activation and deactivation of the signed-in admin.
    Scenario 2  Microsoft 365 group with an owner.
    Scenario 3  Dynamic user security group.
    Scenario 4  Conditional Access policy in report-only mode, scoped to the scenario 1 group.
  -CleanupOnly removes every e360-howto-test-* group and Conditional Access policy (portal-made ones too) and stops.
  Sign-in opens the normal Microsoft sign-in window. -DeviceCode prints a code instead. Needs PowerShell 7 (pwsh).

.EXAMPLE
  pwsh -NoProfile -ExecutionPolicy Bypass -File C:\path\to\scripts\Invoke-E360HowToScenarios.ps1
.EXAMPLE
  pwsh -NoProfile -ExecutionPolicy Bypass -File C:\path\to\scripts\Invoke-E360HowToScenarios.ps1 -CleanupOnly
#>
[CmdletBinding()]
param(
  [string]$TestUserUpn = 'e360-test1@contoso.com',
  [switch]$CleanupOnly,
  [switch]$KeepObjects,
  [switch]$DeviceCode
)
# Windows PowerShell 5.1 fails in Connect-MgGraph with "An error occurred when writing to a listener" when another
# Graph or Az module version is loaded (Azure.Core clash). PowerShell 7 does not, so the script runs there only.
if ($PSVersionTable.PSEdition -ne 'Core') { throw 'Run this with PowerShell 7: pwsh -NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"' }
$ErrorActionPreference = 'Stop'
$logDir = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $logDir "run-$stamp.log") | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
function Step([string]$Name, [scriptblock]$Do) {
  Write-Host "`n=== $Name"
  try { $out = & $Do; $results.Add([pscustomobject]@{ Step = $Name; Result = 'PASS'; Detail = "$out" }); Write-Host "PASS: $out" }
  catch { $results.Add([pscustomobject]@{ Step = $Name; Result = 'FAIL'; Detail = $_.Exception.Message }); Write-Host "FAIL: $($_.Exception.Message)" }
}
function Retry([scriptblock]$Do, [int]$Tries = 12, [int]$Seconds = 10) {
  for ($i = 1; $i -le $Tries; $i++) { try { return & $Do } catch { if ($i -eq $Tries) { throw }; Start-Sleep -Seconds $Seconds } }
}

# Install what is missing first, all at the version of Microsoft.Graph.Authentication (mixed versions fail to load),
# then import Authentication before the rest.
$mods = 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Groups', 'Microsoft.Graph.Users', 'Microsoft.Graph.Identity.Governance', 'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Identity.DirectoryManagement'
$auth = Get-Module -ListAvailable Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1
if (-not $auth) { Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force; $auth = Get-Module -ListAvailable Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1 }
foreach ($m in $mods) {
  if (-not (Get-Module -ListAvailable -Name $m | Where-Object Version -eq $auth.Version)) { Install-Module $m -RequiredVersion $auth.Version -Scope CurrentUser -Force -AllowClobber }
}
foreach ($m in $mods) { Import-Module $m -RequiredVersion $auth.Version }
Write-Host "Microsoft Graph PowerShell $($auth.Version) on PowerShell $($PSVersionTable.PSVersion)"

$scopes = 'Group.ReadWrite.All', 'User.Read.All', 'RoleManagement.ReadWrite.Directory',
  'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
  'RoleManagementPolicy.ReadWrite.AzureADGroup', 'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess'
if ($DeviceCode) { Connect-MgGraph -Scopes $scopes -UseDeviceCode -NoWelcome } else { Connect-MgGraph -Scopes $scopes -NoWelcome }
$ctx = Get-MgContext
Write-Host "Signed in as $($ctx.Account) to tenant $($ctx.TenantId)"
$me = Get-MgUser -UserId $ctx.Account

function Remove-TestObjects {
  Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -like 'e360-howto-test-*' | ForEach-Object {
    Remove-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $_.Id; Write-Host "Deleted CA policy $($_.DisplayName)" }
  Get-MgGroup -All -Filter "startswith(displayName,'e360-howto-test-')" | ForEach-Object {
    $g = $_
    Get-MgRoleManagementDirectoryRoleAssignment -All -Filter "principalId eq '$($g.Id)'" | ForEach-Object {
      Remove-MgRoleManagementDirectoryRoleAssignment -UnifiedRoleAssignmentId $_.Id; Write-Host "Removed role assignment $($_.RoleDefinitionId) from $($g.DisplayName)" }
    Remove-MgGroup -GroupId $g.Id; Write-Host "Deleted group $($g.DisplayName)" }
  $left = @(Get-MgGroup -All -Filter "startswith(displayName,'e360-howto-test-')") + @(Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -like 'e360-howto-test-*')
  if ($left.Count) { throw "$($left.Count) test object(s) still present" }
  'no e360-howto-test-* groups or CA policies remain'
}

if ($CleanupOnly) { Step 'Cleanup' { Remove-TestObjects }; $results | Format-Table -AutoSize -Wrap; Stop-Transcript | Out-Null; return }

$testUser = Get-MgUser -UserId $TestUserUpn
$start = (Get-Date).ToUniversalTime().ToString('o')

# ---------- Scenario 1: role-assignable (PIM) group ----------
Step '1a Create role-assignable security group' {
  $script:pimGroup = New-MgGroup -DisplayName 'e360-howto-test-pim-ps' -Description 'Entity 360 how-to test object. Safe to delete.' `
    -MailEnabled:$false -MailNickname 'e360-howto-test-pim-ps' -SecurityEnabled -IsAssignableToRole
  $g = Get-MgGroup -GroupId $pimGroup.Id -Property id,displayName,isAssignableToRole,securityEnabled,groupTypes
  if (-not $g.IsAssignableToRole) { throw 'isAssignableToRole is not true' }
  "id $($g.Id), isAssignableToRole=$($g.IsAssignableToRole), groupTypes=[$($g.GroupTypes -join ',')]"
}
Step '1b Make the test user an eligible member (PIM for Groups)' {
  $r = Retry { New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest -BodyParameter @{
    accessId = 'member'; principalId = $testUser.Id; groupId = $pimGroup.Id; action = 'adminAssign'
    justification = 'Entity 360 how-to test'
    scheduleInfo = @{ startDateTime = $start; expiration = @{ type = 'afterDuration'; duration = 'P365D' } } } }
  "request $($r.Id) status $($r.Status)"
}
Step '1c Self-activate the group (signed-in admin made eligible first), then deactivate' {
  Retry { New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest -BodyParameter @{
    accessId = 'member'; principalId = $me.Id; groupId = $pimGroup.Id; action = 'adminAssign'; justification = 'Entity 360 how-to test'
    scheduleInfo = @{ startDateTime = $start; expiration = @{ type = 'afterDuration'; duration = 'P1D' } } } } | Out-Null
  # Runs before the MFA rule is set (1e): an activation that needs MFA must come from a token with an MFA claim challenge.
  $act = Retry { New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest -BodyParameter @{
    accessId = 'member'; principalId = $me.Id; groupId = $pimGroup.Id; action = 'selfActivate'; justification = 'Entity 360 how-to test activation'
    scheduleInfo = @{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = 'PT1H' } } } }
  $member = Retry { $m = Get-MgGroupMember -GroupId $pimGroup.Id -All | Where-Object Id -eq $me.Id; if (-not $m) { throw 'not a member yet' }; $m }
  Start-Sleep -Seconds 300  # PIM refuses a deactivation within 5 minutes of activation.
  $deact = Retry { New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest -BodyParameter @{
    accessId = 'member'; principalId = $me.Id; groupId = $pimGroup.Id; action = 'selfDeactivate' } }
  "activate status $($act.Status), member while active=$([bool]$member), deactivate status $($deact.Status)"
}

Step '1d Give the group an Entra role (Message Center Reader, active, permanent)' {
  $role = Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq 'Message Center Reader'"
  $ra = New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $pimGroup.Id -RoleDefinitionId $role.Id -DirectoryScopeId '/'
  "assignment $($ra.Id)"
}
Step '1e Set activation rules: 4 hours max, MFA and justification' {
  $a = Retry { $x = Get-MgPolicyRoleManagementPolicyAssignment -Filter "scopeId eq '$($pimGroup.Id)' and scopeType eq 'Group' and roleDefinitionId eq 'member'"; if (-not $x) { throw 'policy assignment not there yet' }; $x }
  $policyId = @($a)[0].PolicyId
  $null = Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Expiration_EndUser_Assignment' -BodyParameter @{
    '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyExpirationRule'; id = 'Expiration_EndUser_Assignment'
    isExpirationRequired = $true; maximumDuration = 'PT4H'
    target = @{ caller = 'EndUser'; operations = @('All'); level = 'Assignment'; inheritableSettings = @(); enforcedSettings = @() } }
  $null = Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Enablement_EndUser_Assignment' -BodyParameter @{
    '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; id = 'Enablement_EndUser_Assignment'
    enabledRules = @('MultiFactorAuthentication', 'Justification')
    target = @{ caller = 'EndUser'; operations = @('All'); level = 'Assignment'; inheritableSettings = @(); enforcedSettings = @() } }
  $exp = Get-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Expiration_EndUser_Assignment'
  $ena = Get-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Enablement_EndUser_Assignment'
  "maximumDuration=$($exp.AdditionalProperties.maximumDuration), enabledRules=$($ena.AdditionalProperties.enabledRules -join ',')"
}
# ---------- Scenario 2: Microsoft 365 group ----------
Step '2 Create Microsoft 365 group with an owner' {
  $script:m365 = New-MgGroup -DisplayName 'e360-howto-test-m365-ps' -Description 'Entity 360 how-to test object. Safe to delete.' `
    -MailEnabled -MailNickname 'e360-howto-test-m365-ps' -SecurityEnabled:$false -GroupTypes 'Unified' -Visibility 'Private' `
    -AdditionalProperties @{ 'owners@odata.bind' = @("https://graph.microsoft.com/v1.0/users/$($me.Id)") }
  $g = Retry { $x = Get-MgGroup -GroupId $m365.Id -Property id,mail,groupTypes,visibility,securityEnabled; if (-not $x.Mail) { throw 'mail not provisioned yet' }; $x }
  $owners = Get-MgGroupOwner -GroupId $m365.Id
  "mail $($g.Mail), groupTypes=[$($g.GroupTypes -join ',')], visibility=$($g.Visibility), owners=$($owners.Count)"
}

# ---------- Scenario 3: dynamic user security group ----------
Step '3 Create dynamic user security group' {
  $script:dyn = New-MgGroup -DisplayName 'e360-howto-test-dyn-ps' -Description 'Entity 360 how-to test object. Safe to delete.' `
    -MailEnabled:$false -MailNickname 'e360-howto-test-dyn-ps' -SecurityEnabled -GroupTypes 'DynamicMembership' `
    -MembershipRule '(user.department -eq "E360HowToTest") -and (user.accountEnabled -eq true)' -MembershipRuleProcessingState 'On'
  $g = Get-MgGroup -GroupId $dyn.Id -Property id,groupTypes,membershipRule,membershipRuleProcessingState
  "groupTypes=[$($g.GroupTypes -join ',')], state=$($g.MembershipRuleProcessingState), rule=$($g.MembershipRule)"
}

# ---------- Scenario 4: Conditional Access, report-only ----------
Step '4 Create report-only Conditional Access policy for the PIM group' {
  $script:ca = New-MgIdentityConditionalAccessPolicy -BodyParameter @{
    displayName = 'e360-howto-test-ca-require-mfa-ps'; state = 'enabledForReportingButNotEnforced'
    conditions = @{ clientAppTypes = @('all'); users = @{ includeGroups = @($pimGroup.Id) }; applications = @{ includeApplications = @('All') } }
    grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
  $p = Get-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $ca.Id
  "state=$($p.State), groups=$($p.Conditions.Users.IncludeGroups -join ','), grant=$($p.GrantControls.BuiltInControls -join ',')"
}

if (-not $KeepObjects) { Step 'Cleanup (portal-made and script-made test objects)' { Remove-TestObjects } }
Write-Host "`n=== Summary"
$results | Format-Table -AutoSize -Wrap
Stop-Transcript | Out-Null
